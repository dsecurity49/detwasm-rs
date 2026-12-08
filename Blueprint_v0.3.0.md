# DetWasm v0.3.0 Blueprint (Deep-Research & Red-Team Hardened)

> Generated 2026-12-08 after inspecting actual 2026 source trees (`tokio-rs/turmoil`, `tigerbeetle/tigerbeetle`, `madsim-rs/madsim`, `awslabs/shuttle`, `antithesishq/antithesis-sdk-rust`, `bytecodealliance/wasmtime`, `apple/foundationdb`) and running 5 independent adversarial red-team audits against proposed v0.3.0 innovations.

---

## 1. Unvarnished Competitive Reality (December 2026)

Our v0.2.0 `Blueprint.md` relied on outdated 2024 assumptions about competitors. Direct source-tree inspection in December 2026 shows where the actual finish line sits today:

| System | Actual 2026 Capabilities (Verified in Source) | Hard Structural Ceiling | Where `detwasm-rs` Still Beats It |
| :--- | :--- | :--- | :--- |
| **`tokio-rs/turmoil`** (`v0.7.2` + `turmoil-net`, `turmoil-fs`, `turmoil-io-uring`) | Standalone simulated kernel TCP/UDP (`TcpSegment`, composable `Rule`/`Verdict`/`RuleGuard`), simulated FS (`turmoil-fs` with exponential I/O latency, `sync_probability`, `corruption_probability`, `O_DIRECT`, torn writes), simulated `io_uring`, deterministic `barriers`. | Still requires manual import shims (`turmoil::fs::shim::std::fs`); leaks `Instant::now()`, `HashMap`, and `getrandom` from transitive crates; panics on TCP buffer full ([Issue #264](https://github.com/tokio-rs/turmoil/issues/264)); **zero** swarm exploration, guidance, or fault shrinking. | True zero-shim determinism sealed at Wasmtime + WASI boundary; multi-language (Rust/Go/Zig); built-in swarm search, guidance, and shrinking. |
| **`tigerbeetle` VOPR** (`src/vopr.zig`, `storage.zig`, `packet_simulator.zig`) | True Swarm Testing (`options_swarm` randomizing fault profiles per seed), `ClusterFaultAtlas`, write misdirects, path clogging bursts, packet replay, asymmetric/stable partitions, 5 online checkers (`StateChecker`, `StorageChecker`, etc.). | Bespoke to TigerBeetle's single-threaded static-allocation Zig engine; **zero** shrinking; **zero** coverage/numeric guidance; not reusable for arbitrary binaries. | Reusable across arbitrary Wasm/WASI binaries; CoW checkpoints + fault shrinking + Perfetto/Elle interop. |
| **Antithesis** (`antithesis-sdk-rust`, bare-metal FreeBSD hypervisor) | Full Linux container multiverse branching, `sancov` coverage + thread pausing, numeric & boolean guidance (`assert_always_less_than!`, `assert_sometimes_greater_than!`, `assert_sometimes_all!`), Multiverse Debugger. | Closed-source SaaS only; 10–30 min debugging rewarm; x86-64 Linux containers only; no built-in per-sector disk corruption/misdirects. | Runs locally on Linux/macOS/Windows and in standard CI in seconds; open-source; full ALICE/Pathfinder crash VFS. |
| **`seedfall`** (Nov 2026, Go `GOOS=wasip1` + `wazero`) | Already runs unmodified Go services (`hashicorp/raft`, NATS JetStream, `bbolt`, `buntdb`, `nutsdb`) on Wasm with torn writes, crashes, partitions, `seedfall shrink`, and already found real upstream zero-days ([findings](https://github.com/kunalgoesbyken/seedfall/blob/main/docs/findings/README.md)). | Go / `wasip1` only (no WASI 0.2/0.3 sockets or async streams); no `mprotect` CoW snapshots; no Antithesis-style numeric guidance; no Perfetto timelines. | Native WASI 0.1 + 0.2.12 + 0.3.0 (Rust/Tokio + Go + Zig), `mprotect` CoW snapshots, numeric guidance + trace-prefix branching, Perfetto + Elle. |
| **`madsim-rs/madsim`** | `libc` symbol interposition (`clock_gettime`, `getentropy`), Cargo crate renaming (`madsim-tokio`, `madsim-tonic`). | `FsSim::power_fail` is still an unimplemented `// TODO` stub (`madsim/src/sim/fs.rs:50-53`); fragile Cargo forks; Rust-only. | Real crash-consistent VFS (`DetVfs`) with torn writes, parent-dir `fsync`, hard links, and zero Cargo/libc shims. |
| **`wasmtime 50/51` itself** | Added `wasmtime::rr` record/replay and `wasmtime-wizer`. | `wasmtime::rr` explicitly bails on WASI Components (`"record/replay does not support components"`), and `wasmtime-wasi` `wasi:clocks` hardcodes `tokio::time::sleep`! | `detwasm-rs` is currently the **only** zero-Tokio deterministic WASI 0.2.12 / 0.3.0 cluster host. |

### Where `detwasm-rs v0.2.0` Is Behind Today
1. **Static single-regime chaos**: runs all seeds with one fixed `ChaosConfig` instead of VOPR-style per-seed Swarm Testing.
2. **No guidance / hill-climbing**: has `always!`/`sometimes!`, but no Antithesis-style numeric/boolean guidance or prefix branching toward invariant violations.
3. **WASI 0.2/0.3 clusters lag Core Actors**: no Perfetto `.pftrace` export, no composable `PacketRule` / UDP clogging / replay / jitter, no fail-slow disk latency, and no offline Pathfinder double-crash enumerator.
4. **Brittle `trigger_step` fault tape**: removing an early fault shifts downstream step indices (causing `seed 79` to stall at `57 -> 57` in `ddmin`).
5. **Unix-only**: fails to build on Windows (`#[cfg(unix)]` `mprotect` in `detwasm-snap`).
6. **Toy examples only**: lacks a real-world disk+network crash/durability showcase and CoW-branching benchmark.

---

## 2. Adversarial Red-Team Scorecard (5 Alien Space Candidates)

| Candidate Proposed | Verdict | Score | #1 Single Point of Failure | Hardened Pivot Adopted for `v0.3.0` |
| :--- | :---: | :---: | :--- | :--- |
| **A. Numeric/Boolean Guidance + 4 KiB CoW Pareto-Frontier Multiverse + VOPR Swarm** | **PIVOT** | 38 / 100 | 4 KiB CoW cannot snapshot WASI 0.2/0.3 async fibers (`wasmtime-fiber`); $d$-dim Pareto frontier blows up memory/VMAs and breaks parallel determinism. | **VOPR-Style Swarm Testing** + **Numeric/Boolean Guidance (`always_lt!`, `sometimes_gt!`, `sometimes_all!`)** + **Bounded Per-Assertion Champion Pool ($K=2$) with Quiescent Trace-Prefix Branching `(base_seed, swarm_profile, prefix_step)`** (works identically on Core Actors AND WASI 0.2/0.3!). |
| **B. Unified WASI 0.2/0.3 Chaos Engine (VOPR + Perseus + FaultAtlas + Pathfinder + PCTCP)** | **PIVOT** | 34 / 100 | Applying packet loss/replay/reorder directly to TCP streams violates TCP's reliable in-order contract (fake bugs); `ClusterFaultAtlas` is impossible without fixed replica schemas; Pathfinder is offline DAG enumeration, not live fiber forking. | **Protocol-Honest `DetSocketHub`** (loss/replay/reorder/clogging/composable `PacketRule` strictly on **UDP**; valid TCP faults—jitter, blackhole/clog stalls, half-open `RST`, chunk coalescing/fragmentation—on **TCP**) + **Offline Pathfinder Persistence-Graph Crash Enumerator + Double-Crash** + **Empirical `DiskLatencyModel`** + **Unified WASI 0.2/0.3 Perfetto `.pftrace`**. |
| **C. `mprotect` Spin-Loop Purity Oracle + Causal Backward Slicer + CoW ProbDD** | **PIVOT** | 34 / 100 | Rust's `__stack_pointer` shadow stack dirties a page on every poll (0% hit rate), mutable Wasm globals dirty 0 pages (unsound), and dropped heartbeats leave no causal edge. `trigger_step` index-shifting broke `seed 79`, not `ddmin`. | **Event/Time-Anchored Fault Tape** (DEMi-style time/target/local-seq triggers + interval partitions) + **Drop-in ProbDD (ESEC/FSE '21)** ($O(n)$ vs $O(n^2)$) + mandatory cold-replay verification. |
| **D. Peer Fuzztruction (Runtime Wasm Instruction Mutation)** | **KILL** | 18 / 100 | Contradicts zero-bytecode-rewriting on stock Wasmtime 50, and generating checksum-valid Byzantine RPCs against Raft/Paxos CFT protocols causes ~99% false positives. | **KILLED.** Keep all default fault injection strictly in-model at the host/WASI boundary. |
| **E. Windows `VirtualProtect`/VEH + `raft-rs #600` / `redb` Showcase** | **PIVOT** | 34 / 100 | Custom `unsafe` Windows VEH + 64 KiB granularity has poor solo-maintainer ROI; `raft-rs #600` is pure in-memory and reproduces in 30 lines of native `cargo test` without Wasm. | **Safe `<150 LOC` `#[cfg(windows)]` Portable Snapshotter** (4 KiB chunk-hashed diffing, zero `unsafe` VEH, full Windows CI & release binary) + **Real Crash+Network Showcase** (`redb` / disk-backed WAL + multi-node consensus under torn writes + unsynced dir rename + double-crash + clock skew, plus CoW-branching benchmarks). |

---

## 3. Hardened `v0.3.0` Architecture & Execution Plan

### Pillar 1: Guided Swarm Exploration & Event-Anchored ProbDD Shrinking (`detwasm-sansio`, `detwasm-sim`, `detwasm-verify`)
- **VOPR-Style Swarm Testing (`SwarmProfile`)**: Per-seed randomized sparse subsets & non-uniform weights over fault knobs (partitions, crashes, clock skew/drift, disk torn-writes, buggify activation, PCTCP depth) derived deterministically from `Seed64`.
- **Antithesis-Grade Numeric & Boolean Guidance**:
  - Add `always_lt!`, `always_gt!`, `sometimes_gt!`, `sometimes_lt!`, and `sometimes_all!` in `detwasm-sansio` + `env::det_guide_numeric` / `env::det_guide_bool` host imports (and WASI stdout/stderr marker support).
  - Track monotonic best margins per assertion ID in a **Bounded Per-Assertion Champion Pool** ($K = 2$ recipes per assertion, 50% fresh swarm / 50% guidance-mutated trace-prefix branches `(base_seed, swarm_profile, prefix_step)`), merged deterministically at canonical batch boundaries across parallel workers. Works identically on Core Actors (accelerated by CoW checkpoints) AND WASI 0.2/0.3!
- **Event/Time-Anchored Fault Tape + ProbDD Shrinker**:
  - Upgrade `ScheduledFault` so replay/shrinking anchors faults to position-independent `(deliver_at, target, op)` (and interval windows) rather than brittle `trigger_step` counts, eliminating index-shift cliffs (like `seed 79`).
  - Replace Zeller `ddmin` in `shrink_fault_tape` with **ProbDD (ESEC/FSE '21)** + CoW prefix jumps + mandatory cold-replay verification from step 0.

### Pillar 2: Protocol-Honest WASI 0.2/0.3 Chaos Engine & Offline Pathfinder Double-Crash (`detwasm-runtime`, `detwasm-verify`)
- **Protocol-Honest `DetSocketHub` Pathologies**:
  - Add composable `PacketRule` (`FnMut(&PacketMeta) -> PacketVerdict::{Pass, Delay(u64), Drop, Duplicate(u64)}`) and VOPR-style **UDP** pathologies: packet loss, packet replay/duplication, jitter/reordering, and link clogging bursts (`clog_prob`, `clog_duration_ns`).
  - Keep **TCP** 100% stream-honest: translate link pathologies into valid TCP effects (variable delivery jitter, asymmetric blackhole/clog stalls, half-open `RST`, arbitrary `read()` chunk fragmentation/coalescing, and window throttling)—never corrupting or duplicating in-order TCP bytes.
  - Add `PartitionMode` (`IsolateSingle`, `UniformPartition`, `Asymmetric`) and stability floors so partitions last long enough to trigger elections.
- **Empirical `DiskLatencyModel` & Offline Pathfinder Persistence-Graph Crash Enumerator (`DetVfs`)**:
  - Add deterministic fail-slow read/write/`fsync` virtual-time latency regimes (zero wall-clock cost!) with clean WASI 0.3 async cancellation handling.
  - Record every mutating `DetVfs` syscall (`write`, `pwrite`, `truncate`, `rename`, `link_at`, `unlink`, `sync_file`, `sync_dir`) into an append-only persistence DAG.
  - Add `DetVfs::enumerate_crash_images(max_images, seed)` (offline Pathfinder-style DAG cuts along `fsync` barriers) that materializes representative post-crash `DetVfs` states for cold-boot recovery testing—plus a second-pass **Double-Crash (`crash-during-recovery`)** harness helper!
- **Unified WASI 0.2/0.3 Perfetto `.pftrace` Export**:
  - Emit native Perfetto `.pftrace` timelines directly from `DetWasiP2Cluster` and `DetWasiP3Cluster` (per-node tracks, socket flow arrows, partition/clog/crash/disk-stall spans, and guidance counter tracks) via `detwasm cluster --perfetto`.

### Pillar 3: Cross-Platform Windows Portability (`detwasm-snap`, `detwasm-runtime`, CI & Release)
- Implement a clean, safe, `<150 LOC` `#[cfg(windows)]` `TrackedRegion` backend using `Vec<u8>` + 4 KiB chunk-hashed diffing against the parent `PageTree` (zero `unsafe` VEH hacks, zero Wasmtime ABI fragility), keeping full `mprotect`/`SIGSEGV` CoW on Linux/macOS.
- Gate Unix-only signal wiring cleanly so all 7 crates compile, pass `cargo test --locked --workspace`, and ship `x86_64-pc-windows-msvc` binaries in `.github/workflows/ci.yml` and `.github/workflows/release.yml`.

### Pillar 4: Real-World Crash+Network Showcase & Benchmarks (`examples/`)
- Ship a real-world **disk-backed WAL + replicated KV / `redb`-on-WASI** crash-consistency & network-chaos showcase exercising **offline Pathfinder double-crash + torn writes + unsynced `link_at`/`rename` + clock skew + UDP clogging + Perfetto `.pftrace`**, demonstrating bugs that native `cargo test` cannot catch without Wasm/VFS/network fault injection.
- Ship reproducible **CoW checkpoint branching vs. cold-restart** and **ProbDD vs. `ddmin`** benchmarks.
