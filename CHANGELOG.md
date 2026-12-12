# Changelog

All notable changes to `detwasm-rs` are listed below.

## [0.4.0] - 2026-12-12

### Core Engine, Snapshots & Performance
- **High-Density Snapshot Engine (`detwasm-snap`):** Added 3-tier dirty tracking, AVX2/NEON/scalar 4 KiB SIMD page operations, Depth-1 `XorDelta4K` compression inside a 7-size-class `CasSlabArena`, incremental 128-bit `PageTree::zobrist_hash`, Holzmann `SpinBitstate` state deduplication, `BudgetDAG-GC` with `PurgeTag`/`EliteRecipe`, and Griewank `Revolve` checkpoint scheduling.
- **Radix Timing Wheel & Survival Ladder (`detwasm-sim`):** Replaced heap bottlenecks with an 11-level 64-way `RadixTimingWheel` + `EventPool`, safe `SparseSetU32`, `WorkerScratch`, `NetFrameArena`, exact `i128` affine per-node clocks (`NodeClockConfig`/`NodeClockState`), Apollo `1202`-style `SurvivalLadder` with a 256 KiB `MemoryParachute`, `OrthogonalPrf`, `TraceEntryV2` (`parent_seq_id`), and `POS`/`DPOR`/`QL` schedulers alongside `PCTCP` epoch watermarks.
- **Hoisted Runtime & Bounded CmpLog (`detwasm-runtime`):** Added `WasmActorBlueprint` hoisting `Engine` + `Module` + `InstancePre<ActorHostState>` across swarm seeds, exploration branches, blame checkpoints, and shrink evaluations; added optional Wasmtime pooling allocator support (`DetEngineOptions::use_pooling_allocator`); and added bounded load-time CmpLog (`MAX_CMPLOG_SITES = 256`, 4,096-slot ring, `CMPLOG_PER_PC_CAP = 64`).

### Storage, Network & Oracle Upgrades
- **Filesystem Crash Profiles & Lying `fsync` (`detwasm-runtime::vfs`):** Added `PersistenceProfile::{StrictPosix, Ext4Ordered, XfsReorder}` (modeling zero-filled un-fsynced append extents and out-of-order writeback) plus lying `fsync` phantom writes (`phantom_write_prob_ppm`).
- **Grey Failures, SwizzleClog & Virtual HTTP (`detwasm-runtime::sockets`):** Added per-node loopback namespaces (`NodeNetNs`), TCP RFC state tracking with closed-socket GC, FoundationDB-style `SwizzleClogConfig`, HotOS '17 `GreyFailureConfig` (asymmetric drops, Pareto tail latency, slow-loris 1-byte TCP reads, token-bucket throttling), and `DetHttpRequest`/`DetHttpResponse`.
- **Porcupine v2, Elle v2 & Fair-Recovery Liveness (`detwasm-verify::oracle`):** Upgraded linearizability checking with key-disjoint Union-Find partitioning, `PackedBitMask`, 128 MiB memo cap, and witnesses; upgraded Elle to an 8-byte CSR graph + iterative Tarjan SCC adding `GSIa`, `GSIb`, `GNonAdjacent`, and history warnings; and added `FairRecoveryLivenessOracle` (`EventuallyAlways` / `AlwaysEventually`).
- **Entropic Swarm, Beam Search & Causal-Cone ProbDD (`detwasm-verify`):** Added 4-signal Entropic corpus energy with `SpinBitstate` novelty filtering, `ExploreStrategy::Beam { width }` with a hard `2,048` live-snapshot cap, and Adaptive-Prior `ProbDD` tracing causal cones over `parent_seq_id` (`>= 5x` fewer evaluations than `ddmin` on noisy fault tapes).

### CLI, Triage, Studio & OSS Harnesses
- **Library Split, Subcommands & Triage (`detwasm-cli`):** Exposed `detwasm_cli` library crate, added global `--mem-limit-mib`, added `init`, `inspect`, `validate`, and `completions` (`bash`/`zsh`/`fish`/`powershell`), upgraded `.detrepro` to schema v2 (backward-compatible with v1), added DWARF/Wasm `name` symbolization via `gimli`, added SARIF 2.1.0 export (`DETWASM001`–`DETWASM007`) and bounded `<= 32 KiB` schema v2 `TriageBundle`, and adopted strict semantic CI exit codes (`0`, `1`, `2`, `10`, `11`, `12`, `13`).
- **Opt-In `detwasm studio` (`--features studio`):** Added a zero-Tokio localhost HTTP + RFC 6455 WebSocket time-travel debugger with 128-bit `?token=` authentication, `--workspace-root` path confinement, embedded single-file ES2022/SVG UI, and `< 20 ms` `Revolve`-cached timeline scrubbing.
- **OSS Target Harnesses & CI:** Added `v04_oss_targets_showcase` (OpenRaft-style grey failure/liveness + Turso/Limbo-style WAL profiles) and a TinyGo `-target=wasip2` KV guest harness (`guests/tinygo_wasip2_kv/`), and consolidated macOS release builds onto a single `macos-latest` runner.

### Bug Fixes
- Resolved all 15 `v0.3.0` audit defects (`D-01`–`D-15`) across snapshot CoW handling, simulation queue/clock determinism, runtime VFS/socket edge cases, and verification oracles.

## [0.3.0] - 2026-12-10

### New Features
- **Causal Blame & State-Tree Search:** Added `detwasm blame` to pinpoint the narrow step window where a bug becomes likely (with byte-exact memory/global diffs and HTML reports), and `detwasm explore` for BFS/DFS state-tree exploration with hash deduplication.
- **Coverage-Guided Swarm Search:** Added per-seed fault profiles, numeric/boolean guidance assertions (`always_lt!`, `sometimes_gt!`, etc.), prefix branching (`detwasm swarm --guided`), and load-time Wasm branch-edge + comparison-distance instrumentation (`--coverage`) with zero fuel perturbation.
- **Faster Fault Shrinking:** Added probabilistic delta debugging (`--shrinker probdd`) alongside classic `ddmin`.
- **Expanded Disk & Network Faults:** Added sector-level read bitrot, misdirected writes, crash-target corruption, `fsync` `EIO` dirty-bit clearing, slow disk latency spikes, double-crash recovery testing (`detwasm pathfinder --double-crash`), TCP jitter/clogging/short-reads/RST, and UDP drop/duplicate simulation.
- **Transactional Isolation Checker & URW Scheduler:** Added a pure-Rust transactional isolation checker (`detwasm cluster --check-isolation` for `G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item`, and strict serializability) and a uniform random-walk scheduler (`--scheduler urw`).
- **Reports & Diagnostics:** Added self-contained interactive HTML reports (`--html-report`), WASI cluster Perfetto export (`detwasm cluster --perfetto`), regression bisection (`detwasm bisect`), and environment diagnostics (`detwasm doctor`).

### Platform Support & Refactoring
- **Windows Support:** Added a portable 4 KiB chunk-diffing snapshot backend with explicit Wasmtime bounds checks (`signals_based_traps(false)`) and `memcmp`-backed zero-page scanning, plus `windows-latest` CI and `x86_64` release builds.
- **Codebase & Docs Cleanup:** Reorganized runtime, snapshot, simulator, verifier, CLI, and integration tests into domain-focused modules, and simplified all Markdown documentation.

### Bug Fixes
- Fixed Windows linear-memory guard configuration and out-of-bounds trap handling on the portable backend.
- Fixed Apple Silicon (16 KiB page) alignment in `guided_swarm_benchmark` and Windows path/symlink handling in differential FS conformance tests.
- Fixed `ClusterTestHarness::disk_latency()` and `.disk_faults()` so configured disk models are applied to every node's `DetVfs`.
- Fixed guided-swarm `branch_chain` replay and shrinking so replaying branch points preserves `FaultTapeMode` and step counts across `detwasm shrink` and `detwasm replay --probe`.
- Hardened CoW page-tree/signal-handler edge cases, snapshot/restore fidelity, WASI 0.1/0.2/0.3 VFS/socket/DNS invariants, and isolation/linearizability checker edge cases.

## [0.2.0] - 2026-12-01

- Added per-node virtual clock offset (`clock_offset_ns`) and linear drift (`clock_drift_ppm`) across WASI 0.1, 0.2.12, and 0.3.0.
- Added POSIX hard links (`DetVfs::link_at`) with shared inodes, `nlink` tracking, quota checks, and parent-directory `fsync` crash rules.
- Added native Perfetto `.pftrace` export (`detwasm trace`), zero-perturbation replay probes (`--probe`, `--probe-mem`), and Elle JSON history export (`--export-elle`).
- Added guest assertion and fault macros (`always!`, `sometimes!`, `unreachable!`, `buggify!`) in `detwasm-sansio`, plus a priority-change-point scheduler (`--scheduler pctcp`).
- Hardened snapshot locking, signal-handler atomics, WASI 0.3 concurrent timers, WASI 0.2 typed stream errors, and rustdoc coverage.

## [0.1.1] - 2026-12-01

- Fixed Wasmtime `PROT_NONE` linear-memory reservation bounds so out-of-bounds accesses always trap cleanly.
- Fixed `FailureSignature::matches` to match exact `key=<N>` tokens rather than substrings.
- Fixed crates.io publish order and added a dry-run packaging check to the release workflow.
- Expanded workspace test coverage (57 to 136 tests) and added `#![warn(missing_docs)]` on core crates.

## [0.1.0] - 2026-12-01

- Initial release: deterministic Wasmtime 50 actor simulator with `mprotect` snapshots, parallel swarm search, `ddmin` fault shrinking, linearizability checking, and `.dettrace`/`.detrepro` tooling.
- Pure-Rust deterministic WASI 0.1, 0.2.12, and 0.3.0 hosts with crash-consistent virtual filesystem, virtual IPv4/IPv6 TCP/UDP/DNS networking, `ClusterTestHarness`, and `detwasm-sansio`.
