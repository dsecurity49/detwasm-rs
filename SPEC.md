# Technical Specification

**Version:** `0.4.0`  
**Wasm Engine:** `wasmtime 50.0.3` (Cranelift backend, NaN canonicalization enabled, optional pooling allocator, threads and relaxed SIMD disabled)  
**Platforms:** Linux (`x86_64`, `aarch64`), macOS (Apple Silicon, Intel), Windows (`x86_64`)

This document explains how `detwasm-rs` guarantees determinism, snapshots memory, schedules events, models crashes and grey failures, checks properties, and reports CLI results.

---

## 1. How Determinism Works

Given the same seed (`Seed64`), `.wasm` bytes, workload, and fault configuration, `detwasm-rs` produces bit-for-bit identical linear memory, mutable globals, `funcref` tables, virtual disk state, virtual socket state, state hashes, and trace files.

1. **Banned non-deterministic types at compile time:**  
   Workspace `clippy.toml` and `#![deny(clippy::disallowed_types)]` forbid `HashMap`, `HashSet`, `SystemTime`, `Instant`, and `rand::thread_rng` in library crates. Deterministic ordered structures (`BTreeMap`, `BTreeSet`, `Vec`, `SparseSetU32`, `CasSlabArena`) are used everywhere.
2. **Isolated random streams & orthogonal PRFs (`detwasm-types`, `detwasm-sim`):**  
   All randomness uses `ChaCha8Rng` with serializable state (`seed`, `stream`, `word_pos`). Separate streams are derived via BLAKE3 for each node `(NodeId, IncarnationId)`, the network, each node's disk, and the fault injector, plus domain-separated `OrthogonalPrf` for fault/scheduler/coverage independence.
3. **Single-threaded radix-wheel simulator (`detwasm-sim`):**  
   Events are stored in a pooled 11-level 64-way `RadixTimingWheel` (`O(1)` push/pop) ordered strictly by `(deliver_at, seq_id)`. Node crashes increment `IncarnationId` so stale in-flight messages or timers targeting an older incarnation are dropped cleanly.
4. **Exact affine clocks (`detwasm-sim`):**  
   Per-node skewed/drifting clocks are computed using exact `i128` affine arithmetic (`NodeClockConfig`/`NodeClockState`) so virtual timestamps never suffer floating-point rounding drift.
5. **Memory survival & sealed traps (`detwasm-sim`, `detwasm-runtime`):**  
   An Apollo `1202`-style `SurvivalLadder` backed by a pre-allocated 256 KiB `MemoryParachute` degrades non-essential buffers gracefully under memory pressure. On any Wasm trap, remaining fuel is immediately zeroed and `StoreLimitsBuilder` bounds linear-memory growth.

---

## 2. Memory Snapshots, Compression & Time Travel (`detwasm-snap`)

- **Private Wasm State Export (`detwasm-runtime::instrument`):** Before compilation, `export_mutable_globals()` exports private mutable globals (`__detwasm_g{idx}`), tables (`__detwasm_t{idx}`), and function indices (`__detwasm_f{idx}`) so stack pointers and `funcref` tables restore cleanly.
- **3-Tier Dirty Tracking & 4 KiB SIMD Ops:** Regardless of OS page size (4 KiB on Linux/Windows, 16 KiB on Apple Silicon), linear memory is normalized into 4 KiB (`SNAP_PAGE_SIZE = 4096`) pages inside a 4-level 64-way BLAKE3 `PageTree` with incremental 128-bit `zobrist_hash`. AVX2 (`x86_64`), NEON (`aarch64`), and scalar fallback routines accelerate zero-page detection, diffing, and XOR delta encoding.
- **Depth-1 XOR Delta Slabs & `SpinBitstate`:** `XorDelta4K` encodes modified 4 KiB pages against their parent base in a 7-size-class `CasSlabArena`. Holzmann `SpinBitstate` provides compact double-hashed state deduplication, `BudgetDAG-GC` with `PurgeTag` reclaims evicted snapshots, and Griewank `Revolve` schedules checkpoints for sub-20 ms interactive scrubbing.
- **Hoisted `WasmActorBlueprint` (`detwasm-runtime`):** Compiles `Engine` + `Module` + `InstancePre<ActorHostState>` once and reuses it across all swarm seeds, exploration branches, counterfactual blame runs, and shrink evaluations. Optional Wasmtime pooling allocator (`DetEngineOptions::use_pooling_allocator`) is also supported.

---

## 3. Virtual Disk, Networking & WASI Hosts (`detwasm-runtime`)

`detwasm-runtime` compiles WASI 0.2.12 (`wit/`) and WASI 0.3.0 (`wit_p3/`) directly without `wasmtime-wasi`, `tokio`, `cap-std`, `mio`, or `socket2`.

- **Virtual Filesystem (`vfs`):** Two-tier volatile page cache + durable storage supporting `PersistenceProfile::{StrictPosix, Ext4Ordered, XfsReorder}`, lying `fsync` (`phantom_write_prob_ppm`), 512-byte torn writes, parent-directory `fsync` enforcement, disk quotas (`ENOSPC`), `fsync` `EIO` dirty-bit clearing, bitrot, misdirected writes, fail-slow `DiskLatencyModel`, hard links/symlinks, and offline `pathfinder` double-crash enumeration.
- **Virtual Networking (`sockets`):** IPv4/IPv6 TCP, UDP, DNS, and deterministic HTTP/1.1 (`DetHttpRequest`/`DetHttpResponse`) with per-node loopback isolation (`NodeNetNs`), TCP RFC state tracking + closed-socket GC, FoundationDB `SwizzleClogConfig` rolling link clogs, and HotOS '17 `GreyFailureConfig` (asymmetric drops, Pareto tail latency, slow-loris 1-byte TCP reads, and per-link token-bucket throttling).
- **Load-Time Coverage & CmpLog (`instrument`, `actor`):** Zero-source-change Wasm bytecode branch-edge probes and bounded CmpLog (`MAX_CMPLOG_SITES = 256`, 4,096-slot ring, `CMPLOG_PER_PC_CAP = 64` hits/site/step) with exact fuel refunding.

---

## 4. Search, Checkers, Shrinking & Triage (`detwasm-verify`, `detwasm-cli`)

- **Schedulers (`detwasm-sim`):** `fifo`, `pctcp` (with epoch watermark), `urw`, `pos` (Partial Order Sampling), `dpor` (Dynamic Partial Order Reduction), and `ql` (Q-Learning priority steering).
- **Search & Shrinking (`detwasm-verify`):**
  - `EntropicCorpus` computes 4-signal domain-tagged Shannon information energy (fixed-point millibits) with `times_fuzzed` decay and `SpinBitstate` novelty filtering.
  - `ExploreStrategy::Beam { width }` enforces a hard `2,048` live-snapshot frontier cap (`DEFAULT_MAX_LIVE_SNAPSHOTS`) releasing evicted snapshots immediately.
  - Adaptive-Prior `ProbDD` traces causal cones over `TraceEntryV2::parent_seq_id` and assigns calibrated in-cone/out-of-cone retention priors ($\sigma_{\text{in}} = \min(0.25, 2.5/|C|)$, $\sigma_{\text{out}} = \min(0.01, 0.5/n)$).
- **Formal Oracles (`detwasm-verify::oracle`):**
  - **Porcupine v2:** Key-disjoint Union-Find partitioning + real-time merge + `PackedBitMask` + 128 MiB memo ceiling + counterexample witness.
  - **Elle v2:** 8-byte CSR adjacency + iterative Tarjan SCC detecting `G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item`, `GSIa`, `GSIb`, `GNonAdjacent`, and `StrictSerializability` with history warnings.
  - **Fair-Recovery Liveness:** `FairRecoveryLivenessOracle` verifies `EventuallyAlways` (`<>[] P`) and `AlwaysEventually` (`[]<> P`) over fault-free healing tails.
- **Artifacts & Triage (`detwasm-cli::triage`):**
  - `.detrepro` schema v2 (backward-compatible with v1), `.dettrace` / `.dettrace.zst` ledgers, Perfetto `.pftrace`, and interactive HTML/SVG audit reports.
  - `WasmSymbolizer` parses DWARF `.debug_*` sections via `gimli` with fallback to Wasm `name` sections.
  - SARIF 2.1.0 (`DETWASM001`–`DETWASM007`) and bounded `TriageBundle` (schema v2, strictly `<= 32 KiB`).
  - Opt-in `detwasm studio` (`--features studio`): zero-Tokio localhost HTTP + RFC 6455 WebSocket server with 128-bit `?token=` auth, `--workspace-root` confinement, and `< 20 ms` `Revolve`-cached timeline scrubbing.

---

## 5. Strict CLI Exit Codes (`detwasm`)

| Exit Code | Constant | Meaning |
| :--- | :--- | :--- |
| `0` | `EXIT_PASS` | Clean pass, identical traces/builds, or successful shrink/scaffold/validate |
| `1` | `EXIT_ERROR` | Runtime, I/O, manifest, or configuration error |
| `2` | `EXIT_USAGE` | Invalid CLI arguments or flags (`clap`) |
| `10` | `EXIT_VIOLATION` | Safety invariant, linearizability, isolation, trap, deadlock, counterexample, blame, or crash-consistency violation |
| `11` | `EXIT_VACUOUS` | Required `sometimes!` property had 0 hits across the campaign |
| `12` | `EXIT_NONDETERMINISM` | `--check-determinism` detected state or trace divergence on identical seeds |
| `13` | `EXIT_DIVERGENCE` | `detwasm diff` or `detwasm bisect` pinpointed behavioral divergence |
