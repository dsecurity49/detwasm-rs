# Changelog

All notable changes to `detwasm-rs` are listed below.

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
