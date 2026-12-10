# Changelog

All notable changes to `detwasm-rs` are documented in this file.

## [0.3.0] - 2026-12-10

### Hardening & Bug Fixes

- **Cross-Platform & Replay/Harness Hardening**: Aligned portable `DetMemoryCreator` guard sizing (`guard_bytes = 0` on Windows) and `linux|macos` `cfg` gates across `detwasm-snap` and `detwasm-runtime`, fixed 16 KiB Apple Silicon / Windows alignment in `guided_swarm_benchmark`, wired `ClusterTestHarness::disk_latency()` and `.disk_faults()` into per-node `DetVfs`, added `SimCluster::apply_branch_replay` preserving `FaultTapeMode` during replay/shrinking, and threaded `branch_chain` through `shrink_fault_tape_with_branches`, `detwasm shrink`, and `detwasm replay --probe`.
- **Full-Workspace Audit Hardening**: Resolved CoW page-tree/signal-handler/aliasing edge cases, `fault_rng` & snapshot/restore fidelity across `detwasm-snap`/`detwasm-sim`/`detwasm-runtime`, WASI 0.1/0.2/0.3 VFS/socket/DNS/sync-latency invariants, Adya/Elle (RMW version-order + fractured list-append) & Porcupine/Eventually oracle soundness, guided-swarm multi-stage `branch_chain` replay, snapshot reclamation in `explore`, and CLI `swarm`/`cluster`/`bisect` wiring.
- Added 4 KiB CoW multiverse counterfactual causality analysis (`run_counterfactual_blame`, `detwasm blame`) plotting `P(bug | t_i)` across checkpoints with byte-exact Wasm memory/global diffs, plus Stateright-style explicit-state BFS/DFS model checking (`run_snapshot_tree_explorer`, `detwasm explore`) directly over compiled `.wasm` binaries via BLAKE3 Merkle state-hash deduplication.
- Upgraded load-time Wasm bytecode instrumentation (`instrument_edge_coverage`, `--coverage`) to true AFL++ `(prev_loc >> 1) ^ cur_loc` edge-pair hashing (with `br_if` probes) plus stack-invariant `i32`/`i64` CmpLog operand-distance probes (zero-perturbation `+2`/`+7` fuel refunds) fed directly into `GuidanceSummary` and `run_guided_swarm`.
- Added TigerBeetle-grade storage fault atlas & Antithesis `fsyncgate` to `DetVfs` (`read_bitrot_prob_ppm` persistent sector-seeded bitrot, `write_misdirect_prob_ppm` misdirected writes, `crash_corrupt_prob_ppm` crash-target corruption, `fsync_eio_prob_ppm` Linux `errseq_t` dirty-bit-cleared EIO) and coupled `DiskLatencyModel` across all WASI 0.1/0.2/0.3 `read`, `write`, `sync`, and `sync_data` paths.
- Added ASPLOS '25 Selectively Uniform Random Walk scheduling (`SchedulerMode::Urw`, `--scheduler urw`) and multi-operation `TXN` stdout parsing in `detwasm cluster --check-isolation` for full Adya/Elle `G0`/`G1a`/`G1b`/`G1c`/`G-single`/`G2-item` Write Skew verification.
- Added zero-source-change load-time Wasm bytecode branch-edge coverage instrumentation (`instrument_edge_coverage`, `detwasm swarm --guided --coverage`) with zero-perturbation fuel refunding, fused directly into the `run_guided_swarm` champion pool.
- Added VOPR-style per-seed `SwarmProfile` fault regimes, Antithesis-grade numeric/boolean guidance (`always_lt!`, `always_le!`, `always_gt!`, `always_ge!`, `sometimes_gt!`, `sometimes_lt!`, `sometimes_all!`, `always_some!`), bounded per-assertion champion trace-prefix branching (`run_guided_swarm`, `detwasm swarm --guided`), and `ProbDD` (ESEC/FSE '21) probabilistic delta debugging (`--shrinker probdd|ddmin`).
- Added protocol-honest TCP/UDP pathologies across `DetSocketHub`, `WasiClusterManifest`, and `ClusterTestHarness` (`UdpPathologyConfig` drop/duplicate; `TcpPathologyConfig` monotonic jitter, `WasiClusterFault::ClogLink`, half-open `RST`, and adversarial short-`read()` chunking).
- Added offline Pathfinder crash-image enumeration & Double-Crash (`crash-during-recovery`) verification (`DetVfs::enumerate_crash_images`, `run_wasip2_pathfinder`, `detwasm pathfinder --double-crash`), `PersistenceOp` logging, and fail-slow `DiskLatencyModel` tail spikes.
- Added self-contained interactive HTML/SVG audit reports (`detwasm-verify::report`, `--html-report` on `replay`/`trace`/`cluster`/`bisect`), live WASI 0.2/0.3 Perfetto `.pftrace` tracing (`detwasm cluster --perfetto`), `detwasm bisect` deterministic regression bisector, and `detwasm doctor`.
- Added a native pure-Rust Adya/Elle Direct Serialization Graph transactional isolation checker (`check_elle_isolation` in `detwasm-verify::oracle`, `detwasm cluster --check-isolation`) detecting `G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item` Write Skew, and `StrictSerializability` with zero JVM.
- Added TigerBeetle-style silent disk bitrot injection (`DetVfs::corrupt_durable_byte`, `WasiClusterFault::CorruptDiskSector`, `ClusterTestHarness::corrupt_disk_sector`) and byte-exact Wasm linear-memory + global time-travel diffing (`detwasm_snap::diff_node_snapshots`) wired into `detwasm bisect`.
- Added a zero-VEH portable 4 KiB chunk-diffing `TrackedRegion` backend for Windows (`windows-latest` CI + `x86_64-pc-windows-msvc` release `.zip`), real compiled WASI 0.2 WAL double-crash guest (`guests/wasip2_pathfinder_wal`), and two runnable showcases (`wal_double_crash_pathfinder`, `guided_swarm_benchmark`).

## [0.2.0] - 2026-12-01
- Added per-node virtual clock skew (`clock_offset_ns`) and linear drift (`clock_drift_ppm`) across WASI 0.1, 0.2.12, and 0.3.0 with monotonic inverse deadline conversion.
- Implemented POSIX hard links (`DetVfs::link_at`) with shared inode identity, `nlink` tracking, quota accounting, and ALICE parent-dir `fsync` crash consistency across WASI 0.1/0.2/0.3.
- Added native Perfetto `.pftrace` export (`TracePacket.zstd_compressed_packets`, per-node tracks, `fixed64` `flow_ids`), `detwasm trace` subcommand, zero-perturbation host-side `--probe`/`--probe-mem` replay inspection, and `elle-cli`-compatible JSON history export (`--export-elle`).
- Added guest property & fault macros (`always!`, `sometimes!`, `unreachable!`, `buggify!`) in `detwasm-sansio`, a deterministic `PCTCP` priority-change-point scheduler (`--scheduler pctcp`), and happens-before novelty tracking.
- Hardened `TrackedRegion` locking and signal-handler atomics, `SimCluster` snapshot/restore state and per-node partition isolation, WASI 0.3 concurrent timer tracking, WASI 0.2 typed stream error codes, `LinearizabilityResult::Unknown` budget reporting, and `#![warn(missing_docs)]` + runnable examples.

## [0.1.1] - 2026-12-01
- Fixed Wasmtime linear-memory `PROT_NONE` reservation bounds in `DetMemoryCreator` so out-of-bounds guest accesses always trap with `MemoryOutOfBounds`.
- Fixed `FailureSignature::matches` to match exact `key=<N>` tokens instead of substrings.
- Fixed crates.io publish order, added idempotent publish checks, and added a `Publish Dry-Run` preflight gate to `release.yml`.
- Expanded workspace test coverage (57 → 136 tests) and added rustdoc (`#![warn(missing_docs)]` on core crates).

## [0.1.0] - 2026-12-01
- Deterministic Wasmtime 50 core actor simulator with `mprotect` CoW snapshots, parallel swarm search, `ddmin` fault shrinking, Porcupine linearizability checks, and `.dettrace`/`.detrepro` tooling.
- Pure-Rust, zero-Tokio deterministic WASI 0.1 (`wasip1`), 0.2.12 (`wasip2`), and 0.3.0 (`wasip3`) hosts.
- Crash-consistent virtual filesystem (`DetVfs`) with 512-byte torn writes, parent-dir `fsync` rules, `ENOSPC`/`EIO` injection, timestamps, and symlinks.
- Virtual IPv4/IPv6 TCP, UDP, and DNS networking (`DetSocketHub`) with backpressure, latency, partitions, and `PowerLossCrash` restarts.
- `ClusterTestHarness` for `cargo test`, `#![no_std]` `detwasm-sansio` SDK, and 5-target Linux/macOS release binaries.
- Known limits: Unix-only (Linux/macOS); WASI hard links (`link_at`) and `wasi:http` are not yet implemented.
