# Changelog

All notable changes to `detwasm-rs` are listed below.

## [0.6.0] - 2026-12-29

### Added & Improved
- Added a real third-party OSS WASI Preview 2 showcase (`guests/wasip2_redb_kv/`) compiling unmodified `redb 5.0.1` to `wasm32-wasip2`, gated in CI under `detwasm cluster` (Porcupine linearizability + Elle isolation), `detwasm pathfinder`, and `--guided` fuzzing.
- Added zero-source-change WASI P2/P3 Component Model edge-coverage and CmpLog instrumentation (`detwasm:cov/hooks@0.1.0` via `wasm-encoder 0.263` `ReencodeComponent`) with transitive `cabi_*` exclusion and deferred probe-fuel accounting preserving `fuel_async_yield_interval`.
- Added the `wasi_fuzz` coverage-guided cluster fuzzing engine with Entropic power scheduling, bias-corrected Chao1 and Good-Turing saturation metrics, Taguchi/AETG strength-2 orthogonal seeding, Mackworth AC-3 validation (`FaultPolicy::Safety` vs. `Liveness`), and 8 deterministic fault-schedule mutators.
- Added `--guided`, `--cmplog`, `--ortho-seed`, and `--fault-policy <safety|liveness>` flags to `detwasm cluster`, plus 6 backward-compatible `#[serde(default)]` fields on `WasiClusterManifest`.
- Added shared `CmpLogEntry`, `CoverageSummary`, `FaultPolicy`, and `chao1_bias_corrected` in `detwasm-types` (keeping `detwasm-verify` zero-Wasmtime) and bounded `DetVfsSnapshot::diff` (`256` nodes / `512 KiB` cap with dirty/fsyncgate/phantom/bitrot sector flags).
- Added interactive multi-branch fault injection and diff inspection to `detwasm studio` (`GET /api/branches`, `POST /api/branch/inject`, `POST /api/branch/select`, `DELETE /api/branch`, `GET /api/diff/memory`, `GET /api/diff/vfs`) with `16 KiB` `BufReader`-safe JSON POST framing and honest `501` mode gating.
- Upgraded `studio_ui.html` with an offline Canvas 2D branch-DAG toolbar, click-to-inject fault controls, and side-by-side linear-memory hex and VFS sector diff panels.

### Fixed
- Hardened core runtime, VFS, sockets, WASI P1/P2/P3/HTTP P3, simulation schedulers, verification oracles, shrinkers, Studio HTTP/WS framing, and CI across all 7 workspace crates.
- Fixed `PowerLossCrash` restarts in `wasi_fuzz` to preserve each node's original manifest arguments instead of rebooting with empty argv.
- Updated `guests/sansio_kv_core/Cargo.lock`, `action.yml`, and `docs/cli-guide.md` for `v0.6.0` release consistency.

## [0.5.0] - 2026-12-21

### Added & Improved
- Upgraded `wasmtime` to `51.0` (`51.0.2` in `Cargo.lock`), aligned Windows WASI component guard-size and `signals_based_traps(false)` parity, and refreshed stale runtime doc comments.
- Added `WasiClusterFault::WipeDisk` and `UpgradeNode` (with pre-loop compilation, restart state clearing, and P2/P3/CLI trace parity), honest `fdatasync` vs `fsync` metadata rollback (`durable_times` across WASI P1/P2/P3 and `DetVfs`), and decoupled `NodeClockConfig::realtime_drift_ppm`.
- Added a monotonic 5-state Antithesis `AssertionMatrix` (`AlwaysPassed`, `AlwaysFailed`, `SometimesReached`, `SometimesUnreached`, `UnreachableHit`) across simulation, swarm, HTML reports, triage bundles, and CLI output, plus `detwasm replay --verbose-sink` with strict `trace_hash` verification.
- Added a zero-Tokio deterministic `wasi:http@0.3.0` service and middleware chaos harness (`wit_p3/deps/http.wit`, `wasi_http_p3.rs`) over in-memory `stream<u8>` + completion `future` pipes with seeded L7 fault injection and BLAKE3 trace Merkle roots.
- Extended `detwasm studio` with `--mode auto|actor|wasip1|wasi-manifest` and `--wasi-version` for zero-perturbation WASI P1 tracing and O(1) event-level WASI P2/P3 manifest scrubbing (with full workspace path confinement).
- Added a reusable `TrackedRegionPool` (`TrackedRegion::reset_for_reuse`, `PooledRegionHandle`) wired into `DetMemoryCreator` and `WasmActorBlueprint` to recycle linear-memory mappings without `mmap`/`munmap` churn, plus a reusable composite GitHub Action (`action.yml`).
- Added `PersistenceProfile::Ext4Writeback` CLI parsing (`--persistence-profile ext4-writeback`), `ClusterTestHarness::with_last_node_fuel`, `export_perfetto_pftrace_v2` CLI export wiring, and `IsolationAnomaly::StrongSiViolation` separating Adya SI from Strong SI.
- Added RFC 6455 Ping/Pong and Close handling, IPv6 `[::1]` loopback support, and strict single-`Host` header validation in `detwasm studio`.
- Added `rand::thread_rng` to `clippy.toml` disallowed methods and added Studio rustdoc checks to CI.

### Fixed
- Fixed degraded-mode XOR delta RAM corruption, `PagemapScan` init fallback, `mprotect` rollback degradation, `SnapshotStore` shared-`Arc` DAG-GC accounting, slab OOM safety, and `Revolve` split math in `detwasm-snap`.
- Fixed `DetVfs` un-synced rename inode aliasing, durable directory rename subtree loss, `fsyncgate` sector resurrection, distinct `Ext4Ordered`/`Ext4Writeback`/`XfsReorder` crash profiles, per-path Pathfinder barriers, durable bitrot healing, and POSIX path validation.
- Fixed `DetSocketHub` token-bucket 1 ns livelock, node-scoped loopback/wildcard UDP isolation, TCP keep-alive wakeup scheduling, RTT/clog-aware `finish_connect`, partitioned `FIN` delivery, and RFC 9112 HTTP smuggling validation.
- Removed 16-instruction `PROBE_FUEL_HEADROOM` overshoot in `detwasm-runtime`, enforced WASI P1 rights/`is_dir`/pointer validation and shared determinism flags, enforced WASI P2/P3 capability-directory containment, fixed P3 `StreamReader` close-on-error and async `finish` cancellation, and wired `resolve_dns_for_node` and `udp_send_at`.
- Fixed `PctcpState` priority direction, `Tick` trap reward/replay hooks, `StateCell` reset after `wasm32` traps, `SimStateSnapshot` fuel/survival preservation, non-FIFO clock clamping, `DporState`/`QlState` semantics, and guidance macro borrow order.
- Fixed `LinearizabilityOracle` timeout false positives, separated Adya SI from Strong SI, fixed `find_nonadjacent_rw_cycle_in_scc` pruning and SCC anomaly masking, fixed `ProbDD`/`Ddmin` 1-minimality, deterministic multi-worker `run_swarm` merges, Perfetto v2 kinds/UUIDs/flows, and multiverse beam snapshot budgets.
- Fixed component DWARF core-module offsets and tombstones, `bisect` scheduler propagation, multi-seed `cluster --check-determinism`, Studio `/api/scrub` timeout responses, and SARIF URI encoding.
- Hardened coverage/CmpLog probe fuel refunds against guest-forged net-positive fuel loops and unbounded `cov_edges` growth, preserved virtual clocks during Wasm `start`, and rejected reserved `__detwasm_*` export-kind collisions.
- Bounded `DetVfs` guest-controlled file allocations (`64 MiB` default disk quota, `256 MiB` single-file cap, orphan-inode quota enforcement), prevented un-synced rename duplicate crash images, committed `sync_dir` creates under `drop_unfsynced_creates`, and added inode-based `set_times_inode` for WASI P2/P3 `descriptor.set-times`.
- Enforced WASI P1 directory-fd rights attenuation (`ERRNO_NOTCAPABLE`), real `fd_fdstat_get` rights, and `fd_close(3)` invalidation; fixed WASI P2 zero-length `read` EOF and error-path state restoration; and guarded WASI P3 open-inode refcounts on stream-setup errors.
- Prevented `run_with_probe` Tier-2 survival eviction panics, pruned `trace_hashers` on internal snapshot eviction, kept `NetFrameArena` append-only on restore, restored `MemoryParachute` state, verified `reconstruct_node_page_tree` root hashes, made cgroup eviction opt-in, widened `QlState::action_key` to `u64`, sorted `Replay` tapes, and synced `detwasm-sim.wit`.
- Accounted for model heap bytes in Porcupine linearizability memo budgets, fixed v1-to-v2 `payload_len` lifting and `MAX_TRACE_ENTRIES` write enforcement, re-ran 1-minimal shrink sweeps after Phase 3 delay minimization, fixed deterministic swarm error selection and `partitions_checked`, enforced `num_ckpts` ceilings, and caught non-adjacent `rw`+`rt` cycles under Strong SI.
- Pinned Studio checkpoint `SnapshotId`s with `retain`/`release` and O(1) stride calculation, fixed TinyGo and torn-write-safe KV WAL guest fixtures, rejected `swarm --seeds 0`, aligned manifest exit codes and `--mem-limit-mib` help, hid fake v2 zero Merkle roots, added `bisect` flags and `PowerLossCrash` ppm validation, and filtered `<unknown>` DWARF URIs in SARIF.
- Extracted `detwasm-cli` subcommand variants into boxed `#[derive(clap::Args)]` structs, cutting debug `augment_subcommands` stack usage from 1.26 MiB to 108 KiB and eliminating `STATUS_STACK_OVERFLOW` on Windows's 1 MiB main-thread stack.

## [0.4.0] - 2026-12-12

### Added & Improved
- **Faster Simulation & Snapshots:** Hoisted actor compilation (`Engine` + `Module` + pre-linked instances) across swarm seeds, shrinking, blame, and exploration; added optional pooling allocator support; and upgraded 4 KiB snapshot storage with XOR delta compression, reference-counted cleanup, and checkpoint scheduling for fast timeline scrubbing.
- **Deterministic Runtime Scaling:** Replaced simulator priority-queue bottlenecks with a pooled radix timing wheel, switched skewed/drifting node clocks to exact `i128` arithmetic, added graceful memory-pressure degradation with a pre-allocated emergency reserve, and added `POS`, `DPOR`, and `QL` schedulers alongside bounded load-time CmpLog instrumentation.
- **Filesystem Crash Profiles & Network Grey Failures:** Added `strict`, `ext4`, and `xfs` persistence profiles plus probabilistic phantom `fsync` writes. Added per-node loopback isolation, closed-socket GC, rolling link clogs, asymmetric drops, heavy-tail Pareto latency, token-bucket bandwidth throttling, slow-loris 1-byte reads, and a deterministic HTTP/1.1 model.
- **Stronger Oracles, Search & Shrinking:** Partitioned Porcupine linearizability checking by key with counterexample witnesses; upgraded Elle isolation checking to detect `GSIa`, `GSIb`, `GNonAdjacent`, and fractured-history warnings; added fair-recovery temporal liveness checking; and added entropy-guided swarm search, bounded beam exploration, and causal-cone fault shrinking.
- **CLI, CI Triage & Opt-In Studio:** Added `init`, `inspect`, `validate`, `completions`, global `--mem-limit-mib`, schema v2 `.detrepro` and `<= 32 KiB` triage bundles, DWARF/Wasm symbolization, SARIF 2.1.0 output, strict semantic CI exit codes, the opt-in `detwasm studio` time-travel UI (`--features studio`), and TinyGo / OSS cluster reference harnesses.

### Fixed
- Eliminated host memory feedback (`RSS`), non-deterministic floats, and unbounded sparse-table growth from deterministic simulation state and sampling.
- Fixed snapshot cache refcounts, `grow_to` dirty-page tracking on `PagemapScan`, partial TCP writes under bandwidth limits, idle clock stalls during link clogs, instrumented DWARF frame remapping, Porcupine stack overflow on deep single-key histories, and causal-cone self-loops in `ProbDD`.
- Consolidated macOS release builds onto `macos-latest`.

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
