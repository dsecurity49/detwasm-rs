# DetWasm Technical Specification

**Version**: 0.3.0  
**Runtime Engine**: `wasmtime 50.0.3` (Cranelift backend, NaN canonicalization enabled, threads/shared-memory/relaxed-SIMD disabled)  
**Supported Platforms**: Linux x86_64, Linux AArch64, macOS Apple Silicon, macOS Intel, Windows x86_64 (portable 4 KiB chunk-diff backend)

## 1. Determinism Invariants

Given an identical tuple `(Seed64, wasm_bytes, workload, fault_config)`, DetWasm guarantees bit-for-bit identical linear memory, mutable globals, `funcref` tables, virtual filesystem state, virtual socket state, BLAKE3 Merkle roots, and `.dettrace` ledgers.

1. **Compile-Time Ban on Ambient Non-Determinism**:
   - Workspace `clippy.toml` and `#![deny(clippy::disallowed_types)]` ban `std::collections::{HashMap, HashSet}`, `std::time::{SystemTime, Instant}`, and `rand::thread_rng` across all simulation, snapshot, verification, and runtime crates.
   - Deterministic ordered collections (`BTreeMap`, `BTreeSet`, dense `Vec`) are used everywhere.
2. **Domain-Separated PRNG Streams (`detwasm-types`)**:
   - All randomness uses `ChaCha8Rng` with explicit serializable state `(seed: [u8; 32], stream: u64, word_pos: u128)`.
   - Streams are derived via BLAKE3 domain separation (`Seed64::derive_*_rng`):
     - `node_rng[(NodeId, IncarnationId)]`
     - `net_rng`
     - `disk_rng[NodeId]`
     - `fault_rng`
   - Isolating `fault_rng` from `node_rng` and `net_rng` ensures removing faults during `ddmin` shrinking never perturbs node-internal PRNG draws.
3. **Total Event Ordering (`detwasm-sim`)**:
   - Discrete events execute in a single-threaded `BinaryHeap<Reverse<ScheduledEvent>>` strictly ordered by `(deliver_at: SimTimeNs, seq_id: SeqId)`.
   - Every node-targeted event carries `Option<IncarnationId>`; events targeting a prior incarnation after a crash are deterministically dropped and logged (`trace_kind::STALE_DROPPED`).
   - Guest-supplied node targets (`msg.dst`, `ev.target`) are bounds-checked and return `DetError::Simulation` rather than panicking the host.
   - `trace_hash` folds event metadata, `DeliverMsg.key`, and full payload bytes; each `TraceEntry` records the latest cluster Merkle root.
4. **Post-Trap Fuel Sealing**:
   - On any Wasm trap, residual store fuel is immediately zeroed (`store.set_fuel(0)`) to seal architecture-specific post-trap fuel variance between x86_64 and AArch64.
5. **Canonical 4 KiB Merkle Normalization (`detwasm-snap`)**:
   - Regardless of host OS page size (4 KiB x86_64, 16 KiB Apple Silicon, 64 KiB ARM64), all linear memory snapshots normalize into canonical 4 KiB (`SNAP_PAGE_SIZE = 4096`) leaves inside a fixed-depth 4-level 64-ary BLAKE3 `PageTree` (addressing up to 64 GiB with static zero-subtree elision).

## 2. CoW Snapshot & Time-Travel Engine (`detwasm-snap` + `detwasm-runtime`)

### 2.1 Load-Time Bytecode Instrumentation (`detwasm-runtime::instrument`)
Compiled Wasm modules keep compiler-private state (such as `__stack_pointer`, allocator globals, and indirect-call tables) unexported. Before compilation, `export_mutable_globals()` parses and re-encodes the module via `wasmparser` / `wasm-encoder`:
- Exports every unexported mutable global as `__detwasm_g{idx}`.
- Exports every unexported table as `__detwasm_t{idx}`.
- When any table is present, exports canonical function indices as `__detwasm_f{idx}` so `funcref` table slots map cleanly to `Option<u32>` via safe `Func::to_raw`.

### 2.2 `mprotect` Dirty-Page Write-Barrier (`TrackedRegion`)
- Linear memory is allocated inside a fixed-base `PROT_NONE` `mmap` reservation (`memory_may_move(false)`, `memory_guard_size(64 KiB)`).
- Armed pages are set `PROT_READ`. Guest writes trigger `SIGSEGV` (Linux) / `SIGBUS` (macOS), handled via `StoreExt::set_signal_handler` with `Config::macos_use_mach_ports(false)`.
- The signal handler is strictly async-signal-safe: saves/restores `errno`, bounds-checks `si_addr`, promotes the faulting page to `PROT_READ | PROT_WRITE`, sets its atomic dirty bit, and returns `false` on guard pages so Wasmtime traps cleanly with `Trap::MemoryOutOfBounds`.
- **VMA Watermark Coalescing**: When dirty VMA count exceeds `vma_high_water` (`4096`), `mprotect` promotes at 64 KiB Wasm-page granularity to stay well below Linux `vm.max_map_count` (`65530`), while still splitting into 4 KiB canonical leaves at snapshot time.
- **Host-Write Pre-Dirtying**: Host-side mutations to guest memory call `TrackedRegion::mark_range_writable(offset, len)` before writing `Memory::data_mut()`.

### 2.3 Shrink-on-Restore (Linear Memory & Tables)
Wasm linear memories and tables grow monotonically inside a live Wasmtime `Store`. On `restore_snapshot(snap)`:
- If `live_len <= snap.memory.byte_len` and no live table exceeds `snap.tables[name].size`: fast O(D_diff) in-place restore using `Arc::ptr_eq` pruning, plus global and table slot restoration.
- If `live_len > snap.memory.byte_len` or any live table grew past its snapshot size: fast re-instantiation from the cached compiled `Module`, followed by `PageTree`, global, and `funcref` table restoration.

## 3. Wasmtime Deterministic Engine Configuration

Both Core Actor (`build_deterministic_engine`) and WASI Preview 2 (`build_wasip2_engine`) enforce:
- `cranelift_nan_canonicalization(true)`
- `wasm_relaxed_simd(false)`
- `consume_fuel(true)`, `epoch_interruption(false)`
- `memory_init_cow(false)`
- `memory_guard_size(64 * 1024)`
- `max_wasm_stack(1024 * 1024)`
- `async_stack_zeroing(true)`
- `macos_use_mach_ports(false)`
- Per-store `StoreLimitsBuilder` attached via `Store::limiter` (sealing host-RAM-dependent `memory.grow`)
- Wasm threads compiled out completely (`wasmtime` `default-features = false`, omitting `threads`)

## 4. WASI Preview 2 Virtual Host (`detwasm-runtime::wasi_p2`, `vfs`, `sockets`)

DetWasm vendors the WASI 0.2.12 WIT definitions (`wasi:cli/command@0.2.12`) directly and generates host bindings with `wasmtime::component::bindgen!`, avoiding `wasmtime-wasi`, `tokio`, `cap-std`, `mio`, and `socket2`.

### 4.1 Virtual Clocks & Randomness
- `wasi:clocks/monotonic-clock`: Returns `SimTimeNs` (1 µs deterministic resolution).
- `wasi:clocks/wall-clock`: Returns fixed epoch `DET_WALL_EPOCH_SECS` (`1_700_000_000`, `2023-11-14T22:13:20Z`) + `SimTimeNs`.
- `wasi:clocks/timezone`: Fixed UTC (`utc_offset = 0`, `"UTC"`, `in_daylight_saving_time = false`).
- `wasi:random/{random, insecure, insecure-seed}`: Backed strictly by per-node `DetRng`.

### 4.2 Two-Tier Crash-Consistent Virtual Filesystem (`DetVfs`)
- **Tiers**: `durable_files` / `durable_dirs` (persisted state) and volatile `cache_files` (with per-file 512-byte `dirty_sectors: BTreeSet<usize>`).
- **Descriptor Permissions**: `wasi:filesystem/types` enforces `DescriptorFlags::{READ, WRITE, MUTATE_DIRECTORY}` on read, write, append, set-size, create, unlink, and rename operations, attenuating child descriptor flags against the parent directory descriptor.
- **Durability Boundary & Faults**:
  - `sync` and `sync-data` flush `cache_files` to `durable_files`; `sync_dir` commits pending directory mutations (`pending_dirs`).
  - Strict parent-directory `fsync` (`require_parent_dir_sync`): newly created or renamed directory entries are dropped on power loss unless the parent directory was synced (ALICE/CrashMonkey model).
  - Space quota (`max_disk_bytes`): returns `VfsError::NoSpace` (`ErrorCode::InsufficientSpace`) when exceeded.
  - `errseq_t` clean-page `EIO` trap (`inject_next_sync_eio`): fails the next `sync` with `ErrorCode::Io` while clearing dirty bits so a naive retry reports `Ok(())` without persisting the lost data.
- **Crash Model (`crash_power_loss`)**: Drops un-fsynced creates/pending dir entries and either rolls back all dirty sectors (`torn_write_prob_ppm == 0`) or deterministically persists a `disk_rng`-sampled subset of dirty 512-byte sectors, then remounts `cache_files` from `durable_files`.
- **Verification**: Full `snapshot()`, `restore()`, canonical BLAKE3 `merkle_root()` (covering durable + cache inodes and pending dirs), and a differential conformance test (`guests/wasip2_fs_conformance`) asserting byte-for-byte parity with the native host OS filesystem when fault injection is disabled.

### 4.3 Virtual TCP & UDP Hub (`DetSocketHub`)
- **Address Families**: IPv4 and IPv6 (`VirtIp::V4` / `VirtIp::V6`) with strict per-socket family enforcement, wildcard bind (`0.0.0.0` / `[::]`), and IPv4/IPv6 DNS literal/`localhost` resolution.
- **TCP State Machine**: `Unbound -> Binding -> Bound -> ListenPending -> Listening | Connecting -> Connected -> Closed` matching WASI 0.2 multi-step `start-bind`/`finish-bind`, `start-listen`/`finish-listen`, `start-connect`/`finish-connect`, `accept`, `send`/`recv`, and `shutdown`.
- **Backpressure & Virtual Latency**: Bounded per-connection receive buffer (`max_recv_buf_bytes`) enforces partial writes and `WouldBlock` backpressure. Optional virtual TCP delivery latency (`in_flight` queue with `send_at`/`deliver_ready`/`next_delivery_ns`) preserves FIFO ordering and gates `peer_closed` EOF (`FIN`) until all in-flight data is delivered.
- **UDP State Machine**: `Unbound -> Binding -> Bound -> Closed` supporting `start-bind`/`finish-bind`, `stream`, and datagram `send`/`receive`.
- **Fault Injection & Hashing**: Supports `set_node_isolated(node, bool)`, directional `set_link_partition(src, dst, bool)`, `crash_node(node)` (wipes volatile TCBs and notifies peers with `ConnectionReset`), and canonical `merkle_root()` over all socket states, queues, listeners, and partition matrices.

### 4.4 Multi-Node Cooperative Fiber Scheduler (`DetWasiP2Cluster`)
- Only blocking WASI 0.2 poll/stream hostcalls (`wasi:io/poll.poll`, `pollable.block`, `blocking-read`, `blocking-skip`, `blocking-write-and-flush`) are marked `async` in `bindgen!`.
- All N nodes execute inside a single OS thread via Wasmtime lightweight fibers polled in deterministic `NodeId` order (`0..N-1`) using a static no-op `Waker`.
- When all active nodes yield with no socket I/O progress, the scheduler advances `ClusterShared::now` to the earliest pending timer, in-flight TCP delivery, or scheduled `WasiClusterFault` (`PartitionNode`, `LinkPartition`, `PowerLossCrash`, `SetDiskQuota`, `InjectNextSyncEio` with full Store/fiber wipe, socket reset, `DetVfs` crash, and `incarnation + 1` restart).
- Declarative `WasiClusterManifest` JSON files can be run directly via `detwasm cluster` with Porcupine KV linearizability checks, parallel multi-seed swarm mode (`--seeds`, `-j`, `--stop-on-first`), seed-derived random fault injection (`--fuzz-faults`, `--fuzz-window-ms`), and portable fault shrinking (`--shrink-out`).

### 4.5 WASI 0.3.0 Virtual Host & Cooperative Cluster (`detwasm-runtime::wasi_p3`)
- Vendors official WASI 0.3.0 WIT definitions (`wit_p3/`) and compiles bindings via `wasmtime::component::bindgen!` with `component-model-async` enabled and zero `tokio` dependency.
- Shares `wasi_core`, `DetVfs`, and `DetSocketHub` with the WASI 0.2 adapter, implementing `wasi:clocks`, `wasi:random`, `wasi:cli` (`StreamReader`/`FutureReader`), `wasi:filesystem`, and `wasi:sockets` (IPv4 + IPv6 TCP/UDP/DNS).
- `DetWasiP3Cluster` drives N `wasm32-wasip3` components inside a single host thread via `Store::run_concurrent` and `ClusterShared::p3_wakers`, advancing virtual time deterministically across timers, delayed TCP deliveries, and scheduled `WasiClusterFault`s.

## 5. Trace & Artifact Formats (`detwasm-verify`)

### 5.1 `.dettrace` Binary Ledger
- **Header (128 bytes)**:
  - `[0..8]`: Magic `b"DETWASM1"`
  - `[8..12]`: Version `u32` LE (`1`)
  - `[12..20]`: `Seed64` (`u64` LE)
  - `[20..52]`: Guest Wasm BLAKE3 digest (`[u8; 32]`)
  - `[52..60]`: `entry_count` (`u64` LE)
  - `[60..128]`: Reserved zero padding
- **Entries (`entry_count * 80` bytes)**: `#[repr(C)]` `bytemuck::Pod` `TraceEntry`:
  - `sim_time_ns: u64`, `seq_id: u64`, `node_id: u16`, `event_kind: u16`, `flags: u32`, `payload_ref: u64`, `payload_hash: [u8; 16]`, `state_merkle_root: [u8; 32]`.
- **Parser Bounds**: Rejects malformed headers, `entry_count > MAX_TRACE_ENTRIES`, integer overflows (`checked_mul`), and mismatched exact file lengths before allocating.

### 5.2 `.dettrace.zst` Compressed Payload Sidecar
- Zstd-compressed stream beginning with magic `b"DETSIDE1"` + `record_count: u64` LE, followed by length-prefixed (`u32` LE + bytes) records indexed by uncompressed byte offset (`TraceEntry::payload_ref`) and verified against the 128-bit BLAKE3 prefix (`TraceEntry::payload_hash`).

### 5.3 `.detrepro` Portable Failure Artifact
- Pretty-printed JSON containing `wasm_path`, `wasm_blake3`, `seed`, `num_nodes`, `bug_mode`, `max_steps`, `chaos`, `fault_tape`, `original_fault_count`, `violation`, and `merkle_root`.
- `Replay` and `Shrink` verify `wasm_blake3` via `ReproArtifact::verify_wasm_bytes` before executing and accept `--wasm <path>` to override the stored path.

## 6. Verification Oracles, Shrinker & CLI Exit Codes

- **Safety (`always`) & Linearizability**: `LinearizabilityOracle::check<M>` implements Porcupine-style interval DFS over `HistoryOp` invoke/return intervals with deterministic `BTreeSet<(Vec<bool>, M::State)>` memoization (includes reference `KvRegisterModel` supporting `Get`/`Put`/`Cas`).
- **Bounded Virtual-Time Liveness (`EventuallyOracle`)**: Accumulates healthy virtual time when a predicate is false, pausing while `fault_active == true` (`pause_during_active_faults`), and emitting `LivenessViolation` if `healthy_unmet_ns > bound_ns`.
- **Reachability Coverage (`SometimesSummary`)**: Aggregates rare-branch hit counts across parallel swarm workers and fails with exit code `2` if any required assertion was never reached (`missing_sometimes`).
- **Deterministic Parallel Swarm (`run_swarm` & `detwasm cluster --seeds`)**: Uses `earliest_fail_offset: AtomicU64` (`fetch_min`) so `--stop-on-first` deterministically returns the lowest failing seed regardless of OS thread scheduling.
- **3-Phase Fault Shrinker (`shrink_fault_tape`)**:
  1. Prefix truncation (drops faults after the failure step).
  2. Zeller `ddmin` chunk removal + 1-minimal single-fault pass matching `FailureSignature` (`kind`, `key_clause`), jumping to the latest cached CoW checkpoint `<= first_divergence_step(base_tape, candidate)`.
  3. Binary-search parameter minimization over `FaultOp::CrashNode { restart_delay_ms }`.
- **CLI Exit Codes (`detwasm`)**:
  - `0`: Pass
  - `1`: Safety violation, trace divergence, or non-zero guest exit
  - `2`: Vacuous `sometimes` property
  - `3`: Non-determinism detected
