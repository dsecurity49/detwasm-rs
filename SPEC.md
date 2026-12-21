# Technical Specification

**Version:** `0.5.0`  
**Wasm Engine:** `wasmtime 51.0.2` (Cranelift backend, NaN canonicalization enabled, optional pooling allocator and `RRConfig` record/replay mode; threads and relaxed SIMD disabled)  
**Platforms:** Linux (`x86_64`, `aarch64`), macOS (Apple Silicon and Intel), Windows (`x86_64`)

This document describes how `detwasm-rs` is structured and how it guarantees deterministic execution, memory snapshots, virtual I/O, verification checks, and CLI reporting.

---

## 1. Architecture & Crate Flow

```text
detwasm-sansio (#![no_std] zero-dependency guest SDK + WIT contract)

detwasm-types
      │
      └──▶ detwasm-snap (4 KiB page tree, dirty tracking, XOR deltas, store)
                 │
                 └──▶ detwasm-sim (single-threaded event loop, clocks, schedulers, fault tape)
                            │
                            ├──▶ detwasm-runtime (Wasmtime + VFS + sockets + WASI 0.1/0.2/0.3) ──┐
                            │                                                                    ├──▶ detwasm-cli (CLI, triage, SARIF, studio)
                            └──▶ detwasm-verify  (swarm, explore, shrink, oracles, reports) ─────┘
```

- `detwasm-types`, `detwasm-snap`, `detwasm-sim`, `detwasm-verify`, and `detwasm-sansio` stay decoupled from `wasmtime` and host async runtimes; `detwasm-runtime` owns Wasmtime execution, and `detwasm-cli` combines `detwasm-runtime` and `detwasm-verify` for CLI workflows.
- `detwasm-sansio` has zero dependencies and shares the ABI/WIT contract (`wit/detwasm-sim.wit`) with the host actor harness.

---

## 2. Determinism & Simulation Model (`detwasm-types`, `detwasm-sim`)

Given the same seed, `.wasm` binary, workload, and fault config, every run produces bit-identical linear memory, globals, `funcref` tables, virtual disk/socket state, Merkle digests, and traces:

- **Compile-time isolation:** `clippy.toml` bans `HashMap`, `HashSet`, `SystemTime`, `Instant`, and `rand::thread_rng` in library crates. Deterministic ordered containers (`BTreeMap`, `BTreeSet`, bounded `SparseSetU32`) are enforced everywhere.
- **Domain-separated randomness:** All pseudo-random choices derive isolated `ChaCha8` streams (per node incarnation, network, disk, and fault injector) or stateless domain-separated `OrthogonalPrf` draws so adding/removing unrelated checks never perturbs unrelated RNG streams. Legacy `DetRngState` JSON defaults to `V1LegacyModulo` so older reproducers replay faithfully.
- **Strict event ordering & incarnation fencing:** `SimCluster` drives events on one thread using a pooled hierarchical radix timing wheel ordered strictly by `(deliver_at, seq_id)`. Node crashes increment `IncarnationId` so stale timers or in-flight messages from prior incarnations are dropped automatically.
- **Exact virtual clocks:** Per-node offset, linear drift, and NTP-style jumps use exact `i128` affine arithmetic (`NodeClockConfig`/`NodeClockState`) to eliminate floating-point drift divergence across platforms.
- **Deterministic memory survival:** Soft memory limits trigger staged degradation via `SurvivalLadder` using strictly deterministic simulated counters (never host OS `RSS` or wall time), backed by a pre-allocated emergency reserve. Any Wasm trap zeroes remaining fuel immediately, and `StoreLimitsBuilder` bounds linear-memory allocation.

---

## 3. Snapshots, Bytecode Instrumentation & Time Travel (`detwasm-snap`, `detwasm-runtime`)

- **Full Wasm state capture:** Before compiling a core actor, `detwasm-runtime::instrument` exports private mutable globals (`__detwasm_g*`), tables (`__detwasm_t*`), and function references so stack pointers and indirect-call tables restore cleanly alongside linear memory. Compiled `Engine`, `Module`, `InstancePre`, and a bounded `TrackedRegionPool` are hoisted in `WasmActorBlueprint` and reused across swarm seeds, exploration branches, blame checkpoints, and shrink candidates.
- **Canonical 4 KiB page tree:** Regardless of host page size (4 KiB on Linux/Windows, 16 KiB on Apple Silicon), linear memory maps into canonical 4 KiB (`SNAP_PAGE_SIZE = 4096`) BLAKE3 `PageTree` leaves with incremental 128-bit Zobrist hashes.
- **3-tier dirty tracking & delta storage:**
  - Linux uses `mprotect` + `SIGSEGV` (or `PAGEMAP_SCAN` when supported), macOS uses `mprotect` + `SIGBUS`, and Windows uses portable SIMD 4 KiB chunk diffing without signal handlers.
  - Modified pages are XOR-delta compressed (with opt-in `CasSlabArena` via `SnapshotStore::with_slab_arena()`), evicted with reference-counted GC (`PurgeTag` / cache tiers), and scheduled via `Revolve` checkpoints for fast timeline scrubbing.
- **Load-time coverage & symbolization:** Optional branch-edge probes and a bounded CmpLog ring run with automatic fuel headroom/refunds so guest fuel limits stay unchanged. Bytecode offsets are remapped back to the uninstrumented binary so DWARF (`gimli`) and Wasm `name` stack traces resolve accurately.

---

## 4. Virtual Disk, Networking & WASI Hosts (`detwasm-runtime`)

`detwasm-runtime` serves WASI Preview 1, Preview 2 (`wit/`), and 0.3 (`wit_p3/`) over shared pure-Rust virtual devices without `wasmtime-wasi` or `tokio`:

- **Virtual filesystem (`vfs`):**
  - Two-tier volatile page cache + durable storage modeling `StrictPosix`, `Ext4Ordered`, `Ext4Writeback` (zero-filled un-fsynced appends), and `XfsReorder` crash profiles.
  - Models parent-directory `fsync` ordering on hard links/renames, honest `fdatasync` vs `fsync` metadata rollback, lying `fsync` phantom writes, torn 512-byte writes, and `WipeDisk` / `UpgradeNode` faults.
  - Supports quotas (`ENOSPC`), `EIO`, bitrot, misdirected writes, disk latency spikes, and offline double-crash `pathfinder` enumeration.
- **Virtual networking (`sockets`):**
  - IPv4/IPv6 TCP, UDP, DNS, deterministic HTTP/1.1, and `wasi:http@0.3.0` (`service`/`middleware`) L7 chaos with per-node loopback isolation (`NodeNetNs`) and RFC socket lifecycle/GC.
  - Injects rolling `SwizzleClog` clogs and grey failures (asymmetric drops, deterministic Pareto tail latency, token-bucket bandwidth throttling, slow-loris 1-byte reads); idle-time advancement tracks clog recovery timers to avoid false deadlocks.

---

## 5. Verification, Shrinking & Reporting (`detwasm-verify`, `detwasm-cli`)

- **Schedulers & Search:** Supports `fifo`, `pctcp`, `urw`, `pos`, `dpor`, and `ql` schedulers. Coverage-guided swarm search prioritizes rare coverage/comparison features, and `ExploreStrategy` supports `bfs`, `dfs`, and bounded `beam` frontier search.
- **Fault Shrinking:** `ProbDD` traces parent causality across `TraceEntryV2::parent_seq_id` (skipping sub-event self-loops) to prioritize causal faults before pruning noise, falling back cleanly to `ddmin` when requested; `.detrepro` preserves `ReplayAnchored` semantics across replay and shrinking.
- **Formal Oracles:**
  - **Linearizability (`Porcupine`):** Partitioned by key with an iterative bounded search and counterexample witness on failure.
  - **Transactional Isolation (`Elle`):** Builds a compact dependency graph across transactions to flag cycle and anomaly classes (dirty/aborted reads, write skew, fractured reads, and strict-serializability violations).
  - **Liveness:** Evaluates per-node health and recovery over fault-free healing tails, including pre-fault unexpected node exits.
- **Artifacts, Triage & Studio:**
  - `.detrepro` (v1/v2), `.dettrace` / `.dettrace.zst` (v1/v2), Perfetto `.pftrace`, and standalone HTML/SVG audit reports.
  - Monotonic 5-state `AssertionMatrix` (`AlwaysPassed`, `AlwaysFailed`, `SometimesReached`, `SometimesUnreached`, `UnreachableHit`) and retroactive `replay --verbose-sink` / `--export-rr` (`detwasm-rr-v1`).
  - SARIF 2.1.0 (`DETWASM001`–`DETWASM008`), strict `<= 32 KiB` `TriageBundle` JSON, and a reusable composite GitHub Action (`action.yml`).
  - Opt-in `detwasm studio` (`--features studio`) supporting Core Actor CoW scrubbing and event-level WASI P1/P2/P3 scrubbing over localhost HTTP/WebSocket with `?token=` auth and `--workspace-root` path confinement.

---

## 6. Strict CLI Exit Codes (`detwasm`)

| Exit Code | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `EXIT_PASS` | Clean pass, identical traces/builds, or successful shrink/scaffold/validate |
| `1` | `EXIT_ERROR` | Runtime, I/O, manifest, or configuration error |
| `2` | `EXIT_USAGE` | Invalid CLI arguments or usage error |
| `10` | `EXIT_VIOLATION` | Safety invariant, linearizability, isolation, liveness, trap, deadlock, blame, or crash-consistency violation |
| `11` | `EXIT_VACUOUS` | Required `sometimes!` property had 0 hits across the campaign |
| `12` | `EXIT_NONDETERMINISM` | `--check-determinism` detected state or trace divergence on identical seeds |
| `13` | `EXIT_DIVERGENCE` | `detwasm diff` or `detwasm bisect` pinpointed behavioral divergence |
