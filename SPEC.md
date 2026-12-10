# Technical Specification

**Version:** `0.3.0`  
**Wasm Engine:** `wasmtime 50.0.3` (Cranelift backend, NaN canonicalization enabled, threads and relaxed SIMD disabled)  
**Platforms:** Linux (`x86_64`, `aarch64`), macOS (Apple Silicon, Intel), Windows (`x86_64`)

This document explains how `detwasm-rs` guarantees determinism, snapshots memory, models crashes and networking, stores traces, and reports CLI results.

---

## 1. How Determinism Works

Given the same seed (`Seed64`), `.wasm` bytes, workload, and fault configuration, `detwasm-rs` produces bit-for-bit identical linear memory, mutable globals, `funcref` tables, virtual disk state, virtual socket state, state hashes, and trace files.

It enforces this in five ways:

1. **Banned non-deterministic types at compile time:**  
   Workspace `clippy.toml` and `#![deny(clippy::disallowed_types)]` forbid `HashMap`, `HashSet`, `SystemTime`, `Instant`, and `rand::thread_rng` in library crates. Ordered containers (`BTreeMap`, `BTreeSet`, `Vec`) are used everywhere.
2. **Isolated random streams (`detwasm-types`):**  
   All randomness uses `ChaCha8Rng` with explicit, serializable state (`seed`, `stream`, `word_pos`). Separate streams are derived via BLAKE3 for each node `(NodeId, IncarnationId)`, the network, each node's disk, and the fault injector. Keeping `fault_rng` separate ensures removing faults during shrinking does not alter unrelated node or network randomness.
3. **Single-threaded event queue (`detwasm-sim`):**  
   All cluster events run on one thread from a min-heap ordered strictly by `(deliver_at, seq_id)`. Each node crash increments `IncarnationId`, so stale in-flight messages or timers targeting an older incarnation are dropped and logged.
4. **Sealed traps and limits (`detwasm-runtime`):**  
   On any Wasm trap, remaining fuel is immediately zeroed so post-trap fuel counts match across CPU architectures. Per-store memory limits (`StoreLimitsBuilder`) prevent `memory.grow` from depending on host RAM.
5. **Canonical 4 KiB memory hashing (`detwasm-snap`):**  
   Regardless of OS page size (4 KiB on Linux/Windows, 16 KiB on Apple Silicon), linear memory is always split into 4 KiB (`SNAP_PAGE_SIZE = 4096`) pages inside a fixed-depth 4-level 64-way BLAKE3 `PageTree` (supporting up to 64 GiB with zero-page sharing).

---

## 2. Memory Snapshots & Time Travel

### Exporting Private Wasm State (`detwasm-runtime::instrument`)
Compiled Wasm modules keep internal state like `__stack_pointer`, allocator globals, and indirect-call tables unexported. Before compilation, `export_mutable_globals()` rewrites the module to:
- export every unexported mutable global as `__detwasm_g{idx}`,
- export every unexported table as `__detwasm_t{idx}`, and
- export function indices as `__detwasm_f{idx}` when tables exist, so `funcref` slots serialize cleanly as `Option<u32>`.

### Dirty-Page Tracking (`detwasm-snap::tracked_region`)
- **Linux & macOS (`unix`):** Reserves a fixed-base `PROT_NONE` mapping (`memory_may_move(false)`), marks active pages `PROT_READ` after each snapshot, and promotes written pages to `PROT_READ | PROT_WRITE` inside an async-signal-safe `SIGSEGV`/`SIGBUS` handler while setting a bit in an atomic dirty bitmap. If the dirty mapping count exceeds `4096`, promotions coalesce to 64 KiB Wasm pages to stay well under Linux's `vm.max_map_count`.
- **Windows (`portable`):** Uses a pinned heap buffer (`guard_size = 0`) with Wasmtime's `signals_based_traps(false)` so Wasmtime emits explicit bounds checks, and scans active 4 KiB chunks against `PageTree` using `memcmp`-backed comparisons. Both backends produce identical `PageTree` hashes.

### Restoring Snapshots
- When live memory and tables have not grown past the target snapshot, `restore_snapshot` patches only the differing 4 KiB pages in place and restores globals and table entries.
- When live memory or any table grew past the target snapshot, `detwasm-runtime` fast-reinstantiates from the cached compiled `Module` and reloads the snapshot state.

---

## 3. Wasmtime Engine Settings (`detwasm-runtime::engine`)

Core Actor and WASI engines enforce:
- `cranelift_nan_canonicalization(true)`
- `wasm_relaxed_simd(false)`
- `consume_fuel(true)` and `epoch_interruption(false)`
- `memory_init_cow(false)` and `max_wasm_stack(1 MiB)`
- `async_stack_zeroing(true)` (on async WASI engines)
- `macos_use_mach_ports(false)` on macOS
- `memory_guard_size(64 KiB)` on Linux/macOS; `memory_guard_size(0)` + `signals_based_traps(false)` on the portable backend
- Wasm threads omitted completely (`wasmtime` `default-features = false`)

---

## 4. Virtual I/O & WASI Hosts

`detwasm-runtime` compiles bindings directly from vendored WASI 0.2.12 (`wit/`) and WASI 0.3.0 (`wit_p3/`) WIT files without `wasmtime-wasi`, `tokio`, `cap-std`, `mio`, or `socket2`.

### Clocks & Randomness
- Monotonic clock reads `SimTimeNs` (1 µs deterministic resolution) with optional per-node offset and linear drift (`clock_drift_ppm`).
- Wall clock returns `1_700_000_000` (`2023-11-14T22:13:20Z`) + `SimTimeNs`; timezone is fixed UTC.
- Random interfaces draw from each node's isolated `DetRng`.

### Virtual Filesystem (`detwasm-runtime::vfs`)
- **Two-tier storage:** Writes land in a volatile page cache (`cache_files`) with per-file 512-byte dirty sector tracking, and move to `durable_files` only on `sync` / `sync_data`.
- **Directory durability:** With `require_parent_dir_sync` enabled, newly created, renamed, or hard-linked directory entries are lost on power failure unless the parent directory is synced.
- **Fault injection:** Supports disk space quotas (`ENOSPC`), power-loss crashes with optional 512-byte torn writes, `fsync` `EIO` errors that clear dirty bits, persistent sector bitrot, misdirected writes, slow I/O latency spikes (`DiskLatencyModel`), and offline crash-image enumeration (`enumerate_crash_images`) including double crashes during recovery.
- **Permissions & links:** Enforces read/write/mutate-directory descriptor flags, symlinks with loop detection (`ELOOP`), and hard links (`nlink` + shared inodes).

### Virtual Sockets (`detwasm-runtime::sockets`)
- Supports IPv4 and IPv6 TCP, UDP, and literal/`localhost` DNS resolution.
- Models bounded per-connection receive buffers (partial writes and `WouldBlock` backpressure), virtual delivery latency and jitter, short reads, link clogging, node isolation, directional link partitions, UDP packet drops/duplicates, and crash-induced `ConnectionReset`.

### Multi-Node WASI Clusters (`wasi_p2` & `wasi_p3`)
- Runs all nodes on one thread using cooperative Wasmtime fibers (WASI 0.2) or Component Model async tasks (WASI 0.3) polled in deterministic `NodeId` order.
- Advances virtual time to the earliest pending timer, in-flight packet delivery, or scheduled cluster fault whenever all nodes yield.

---

## 5. Trace & Reproducer File Formats (`detwasm-verify`)

### `.dettrace` Binary Trace
- **128-byte header:**
  - `[0..8]`: Magic `b"DETWASM1"`
  - `[8..12]`: Format version (`1u32` little-endian)
  - `[12..20]`: `Seed64` (`u64` little-endian)
  - `[20..52]`: Guest `.wasm` BLAKE3 hash (`[u8; 32]`)
  - `[52..60]`: Entry count (`u64` little-endian)
  - `[60..128]`: Zero padding
- **80-byte entries (`TraceEntry`):** `sim_time_ns`, `seq_id`, `node_id`, `event_kind`, `flags`, `payload_ref`, `payload_hash` (16-byte BLAKE3 prefix), and `state_merkle_root` (32-byte cluster hash).
- The reader checks header magic, entry-count caps, overflow bounds, and exact file size before allocating.

### `.dettrace.zst` Payload Sidecar
- Zstd-compressed stream starting with `b"DETSIDE1"` + `record_count` (`u64` LE), followed by length-prefixed (`u32` LE + bytes) records indexed by uncompressed offset and verified against `TraceEntry::payload_hash`.

### `.detrepro` Failure Bundle
- Pretty-printed JSON storing `wasm_path`, `wasm_blake3`, `seed`, `num_nodes`, `bug_mode`, `max_steps`, `chaos`, `fault_tape`, `branch_chain`, `original_fault_count`, `violation`, and `merkle_root`.
- `detwasm replay` and `detwasm shrink` verify `wasm_blake3` before running and accept `--wasm <path>` if the binary moved.

---

## 6. Verification Checkers, Shrinking & Exit Codes

- **Checkers (`detwasm-verify::oracle`):**
  - Linearizability over invoke/return histories (with a built-in KV register model).
  - Transactional isolation over multi-op transaction logs (`G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item`, and strict serializability).
  - Bounded virtual-time liveness (pausing the timer while faults are active) and reachability tracking (`sometimes!`).
- **Parallel Swarm (`detwasm-verify::swarm`):** Uses an atomic minimum failing offset so `--stop-on-first` always returns the lowest failing seed regardless of OS thread timing.
- **Fault Shrinker (`detwasm-verify::shrink`):** Truncates faults past the failure step, removes unnecessary faults using `ProbDD` or `ddmin` while skipping unchanged prefixes via cached snapshots, and binary-searches crash restart delays.
- **CLI Exit Codes (`detwasm`):**
  - `0`: Pass
  - `1`: Invariant failure, trace divergence, or non-zero guest exit
  - `2`: Required `sometimes` condition was never reached
  - `3`: Non-determinism detected
