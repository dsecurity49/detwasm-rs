# detwasm-rs

`detwasm-rs` is a deterministic distributed-systems simulator and replay runtime written in Rust on top of Wasmtime (`wasmtime 50.0.3`). It runs multi-node WebAssembly clusters inside a single host thread with virtualized clocks, isolated PRNG streams, a simulated network, a crash-consistent virtual filesystem, and `mprotect`-based copy-on-write state snapshots.

Given the same seed, WebAssembly binaries, workload, and fault schedule, every run produces identical linear memory, virtual disk state, socket state, and BLAKE3 Merkle roots without requiring KVM, kernel modules, or hardware performance counters.

## Why

Testing distributed protocols under crashes, partitions, and disk failures is difficult on real machines because scheduling jitter, wall clocks, and OS page caches make rare bugs hard to reproduce. `detwasm-rs` removes ambient non-determinism at the sandbox boundary so a failing cluster run can be replayed deterministically, shrunk to a minimal fault schedule, and diffed event-by-event.

Two execution modes are supported:

- **Actor mode** (`run`, `swarm`, `replay`, `shrink`, `diff`): discrete-event simulation for core Wasm actor modules with `mprotect` CoW snapshots, parallel multi-seed exploration, `.dettrace` binary traces, and CoW-accelerated `ddmin` fault shrinking.
- **WASI Preview 2 mode** (`wasip2`, `cluster`): runs unmodified Rust `wasm32-wasip2` components using standard `std::net`, `std::fs`, `std::time`, and `std::thread::sleep` inside a pure-Rust WASI 0.2.12 virtual host (`DetVfs`, `DetSocketHub`, and a single-threaded cooperative fiber scheduler).

## Quickstart

Install the WASI Preview 2 target if you want to build and run the WASI guest examples:

```sh
rustup target add wasm32-wasip2
```

### WASI Preview 2 cluster (KV service with power-loss fault injection)

`guests/wasip2_kv_service/src/main.rs` is a standard Rust TCP key-value server and client. With `--bug-no-fsync`, writes stay in the volatile page cache and are lost on a simulated power-loss crash, violating linearizability.

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

# Swarm across seeds, verify determinism, and shrink the failing fault schedule
cargo run -p detwasm-cli -- cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism --shrink-out /tmp/min_cluster.json

# Replay the minimal 1-fault manifest from any directory
cargo run -p detwasm-cli -- cluster /tmp/min_cluster.json --check-determinism

# Verify the fsync-fixed configuration passes linearizability
cargo run -p detwasm-cli -- cluster guests/wasip2_kv_service/cluster_fixed.json --check-determinism
```

You can also generate deterministic random crashes and partitions from the seed with `--fuzz-faults <N> --fuzz-window-ms <MS>` instead of hand-writing fault entries.

### Core actor mode (bundled 3-node Raft guest)

`guests/kv_raft.wasm` is a bundled 3-node Raft guest with an intentional stale-leader lease bug (`--bug-mode 1`).

```sh
# Search for a failing seed across 4 threads and save a .detrepro artifact
cargo run -p detwasm-cli -- swarm guests/kv_raft.wasm \
  --seeds 100 -j 4 --stop-on-first --out fail.detrepro

# Shrink the recorded fault tape using CoW snapshots and ddmin
cargo run -p detwasm-cli -- shrink fail.detrepro -o min.detrepro

# Replay the minimized reproducer and export a JSON trace
cargo run -p detwasm-cli -- replay min.detrepro --export-json min_trace.json
```

### Single WASI component and trace diffing

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_wal_node/src/main.rs -o /tmp/wal.wasm
cargo run -p detwasm-cli -- wasip2 /tmp/wal.wasm --seed 777 --check-determinism --arg write

cargo run -p detwasm-cli -- run guests/kv_raft.wasm --seed 1 --steps 500 --trace a.dettrace
cargo run -p detwasm-cli -- run guests/kv_raft.wasm --seed 2 --steps 500 --trace b.dettrace
cargo run -p detwasm-cli -- diff a.dettrace b.dettrace
```

## Architecture

The workspace is split into seven crates. Only `detwasm-runtime` depends on `wasmtime`; the simulator, snapshot store, verification, and Sans-I/O SDK crates remain runtime-agnostic.

- `detwasm-types`: `Seed64`, domain-separated `ChaCha8` PRNG streams (`DetRng`), `SimTimeNs`, `PageHash`, and the 80-byte `TraceEntry` layout.
- `detwasm-snap`: `mprotect` dirty-page write barrier (`TrackedRegion`), 4 KiB 64-ary BLAKE3 `PageTree`, `TableSnapshot`, and refcounted `SnapshotStore`.
- `detwasm-sim`: single-threaded `BinaryHeap` event loop, `VirtualNetwork`, incarnation fencing, fault tape recording/replay, and `SometimesSummary`.
- `detwasm-runtime`: Wasmtime 50 deterministic engine configuration, load-time global/table instrumentation, `DetVfs`, `DetSocketHub` (IPv4/IPv6 TCP/UDP), and `DetWasiP2Cluster`.
- `detwasm-verify`: `.dettrace` and `.dettrace.zst` readers/writers, Porcupine `LinearizabilityOracle`, `EventuallyOracle`, parallel `run_swarm`, and 3-phase `ddmin` shrinker.
- `detwasm-cli`: `detwasm` CLI (`run`, `swarm`, `replay`, `shrink`, `diff`, `wasip2`, `wasip3`, `cluster`) with CI exit codes (`0` pass, `1` violation/divergence, `2` vacuous `sometimes` property, `3` non-determinism).
- `detwasm-sansio`: `#![no_std]`, zero-dependency Sans-I/O state-machine SDK (`DetStateMachine`, `export_det_state_machine!`) for compiling protocol cores to `wasm32-unknown-unknown`.

Workspace `clippy.toml` and `#![deny(clippy::disallowed_types)]` ban `HashMap`, `HashSet`, `SystemTime`, `Instant`, and `thread_rng` in the simulation and runtime crates.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

The test suite includes a differential filesystem conformance test (`guests/wasip2_fs_conformance`) that runs the same POSIX-style workload natively and under `DetWasiP2Host`, verifying identical output when fault injection is disabled.

## When to Use DetWasm

DetWasm trades arbitrary native C FFI and OS threads for sealed determinism and sub-millisecond `mprotect` CoW snapshots inside local `cargo test`.

- **Good fit**: WASI-compilable services (`std::net`, `std::fs`, unmodified `tokio` 1.51+ `current_thread` + `tokio::net`, pure-Rust or `wasi-sdk` SQLite, Go/C/Zig WASI components) and native Rust services that isolate their consensus/protocol/storage core behind `detwasm-sansio` (`guests/sansio_kv_core`) while keeping their native Tokio/C-FFI shell on the host.
- **Not a fit**: Monolithic native binaries tightly coupled to `RocksDB`, `openssl-sys`, `io_uring`, or multi-threaded C libraries that cannot be separated from the protocol core. For those, use a deterministic hypervisor (Antithesis) or native Rust simulators (`turmoil` / `madsim`).

## Status and Limitations

`detwasm-rs` is pre-release (`0.1.0`).

- **Actor mode** supports discrete-event scheduling, `mprotect` CoW snapshots (including shrink-on-restore for linear memory and `funcref` tables), deterministic parallel swarm exploration, `.detrepro` replay, and CoW-accelerated `ddmin` shrinking.
- **WASI Preview 2 mode** supports single-node and multi-node cooperative clusters, descriptor permission enforcement, two-tier crash-consistent storage (512-byte torn writes, parent-dir `fsync`, `ENOSPC`, `errseq_t` `EIO`), bounded TCP backpressure, virtual TCP latency, declarative JSON manifests, Porcupine linearizability checks, parallel multi-seed swarm mode, and manifest fault shrinking.
- **WASI 0.3 mode** (`wasip3`, `DetWasiP3Cluster`): runs unmodified single-node and multi-node `wasm32-wasip3` components over `wasi_core`, `DetVfs`, and `DetSocketHub` (IPv4/IPv6 TCP/UDP/DNS) using Wasmtime 50 Component Model native async (`Store::run_concurrent`, zero Tokio), with byte-for-byte host-OS differential filesystem conformance.

## Documentation

- [`SPEC.md`](SPEC.md): determinism invariants, CoW snapshot design, WASI virtual host semantics, and binary trace formats.
- [`COMPATIBILITY.md`](COMPATIBILITY.md): WASI 0.2.12 vs. WASI 0.3 compatibility plan and support matrix.
- [`CONTRIBUTING.md`](CONTRIBUTING.md): local build setup, determinism rules, and test checklist.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
