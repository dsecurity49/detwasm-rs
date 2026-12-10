# detwasm-rs

**Deterministic simulation testing for WebAssembly distributed systems.**

`detwasm-rs` runs multi-node WebAssembly clusters on a single thread under a seeded RNG. It controls clocks, randomness, networking, and storage so you can inject crashes, partitions, and torn disk writes — then replay and shrink any failing run bit-for-bit.

No KVM, kernel modules, or hardware performance counters required.

## Install

Install from [crates.io](https://crates.io/crates/detwasm-cli):

```sh
cargo install detwasm-cli
```

Or download a prebuilt binary for Linux (`x86_64` GNU/musl, `aarch64`), macOS (Apple Silicon, Intel), or Windows (`x86_64`) from [GitHub Releases](https://github.com/dsecurity49/detwasm-rs/releases), or build from source:

```sh
git clone https://github.com/dsecurity49/detwasm-rs.git
cd detwasm-rs
cargo build --release --locked -p detwasm-cli
```

To compile Rust guest examples, install the WASI targets you need:

```sh
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Example

Compile a standard Rust program to WASI and run it with deterministic clocks, RNG, and virtual disk:

```rust
fn main() {
    println!("hello from deterministic wasi");
}
```

```sh
rustc --target wasm32-wasip2 hello.rs -o hello.wasm
detwasm wasip2 hello.wasm --seed 42 --check-determinism
```

To test a multi-node service under faults, run the bundled key-value cluster (which intentionally skips `fsync` to trigger a power-loss bug):

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

# Explore 8 seeds in parallel and shrink the failure to a minimal fault schedule
detwasm cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism --shrink-out min.json

# Replay the minimal 1-fault reproducer anywhere
detwasm cluster min.json --check-determinism
```

You can also swarm and shrink the bundled 3-node Raft actor guest (`guests/kv_raft.wasm`):

```sh
detwasm swarm guests/kv_raft.wasm --guided --seeds 100 -j 4 --stop-on-first --out fail.detrepro
detwasm shrink fail.detrepro --shrinker probdd -o min.detrepro
detwasm replay min.detrepro --html-report audit.html --perfetto trace.pftrace
detwasm bisect good.wasm bad.wasm --seed 1 --html-report bisect.html
```

## What It Simulates

- **Time & Randomness:** Virtual monotonic/wall clocks (zero real-time sleep) and seeded, domain-separated `ChaCha8` streams.
- **Networking:** Virtual IPv4 and IPv6 TCP, UDP, and DNS with configurable latency, backpressure, node isolation, and directional link partitions.
- **Crash-Consistent Disk:** Two-tier page-cache + durable-disk VFS with 512-byte torn writes, parent-directory `fsync` rules, `ENOSPC` quotas, `EIO` injection, timestamps, and symlinks.
- **Time-Travel Snapshots & Shrinking:** `mprotect` CoW (Linux/macOS) and portable 4 KiB chunk-diff (Windows) memory snapshots, VOPR guided swarm prefix branching, `.detrepro` replay, Perfetto `.pftrace` export, Porcupine linearizability, and `ProbDD`/`ddmin` shrinking.

## Supported Targets & Languages

| Target | CLI Command | Works With |
| :--- | :--- | :--- |
| **WASI Preview 1** (`wasm32-wasip1`) | `detwasm wasip1` | Go (`GOOS=wasip1`), Zig, C/C++ (`wasi-sdk`), TinyGo, Rust |
| **WASI Preview 2** (`wasm32-wasip2`) | `detwasm wasip2`, `detwasm cluster`, `detwasm pathfinder` | Rust (`std::net`, `std::fs`, `tokio` `current_thread`), TinyGo |
| **WASI 0.3** (`wasm32-wasip3`) | `detwasm wasip3`, `detwasm cluster --wasi p3` | Component Model native async guests (zero Tokio in host) |
| **Core Wasm Actor** (`wasm32-unknown-unknown`) | `detwasm run`, `swarm --guided`, `shrink`, `replay`, `bisect`, `diff` | Protocol cores using `detwasm-sansio` or raw actor ABI |

**When to use something else:** If your service is tightly coupled to native C libraries (`RocksDB`, `openssl-sys`), `io_uring`, or OS threads that cannot be compiled to WASI or isolated behind `detwasm-sansio`, consider [turmoil](https://github.com/tokio-rs/turmoil), [madsim](https://github.com/madsim-rs/madsim), or a deterministic hypervisor.

## Crates

Only `detwasm-runtime` depends on `wasmtime`; all other crates are runtime-agnostic.

| Crate | Description |
| :--- | :--- |
| `detwasm-cli` | `detwasm` command-line tool and CI exit codes (`0` pass, `1` violation, `2` vacuous, `3` non-determinism) |
| `detwasm-runtime` | Wasmtime 50 deterministic engine, `DetVfs`, `DetSocketHub`, WASI 0.1/0.2/0.3 hosts, and `ClusterTestHarness` |
| `detwasm-sansio` | `#![no_std]` zero-dependency SDK for isolating protocol state machines into `wasm32-unknown-unknown` |
| `detwasm-sim` | Single-threaded discrete-event scheduler, virtual network, incarnation fencing, and fault tape |
| `detwasm-snap` | `mprotect` dirty-page CoW snapshots and 4 KiB BLAKE3 `PageTree` |
| `detwasm-verify` | `.dettrace`/`.detrepro` I/O, Porcupine linearizability oracle, parallel swarm, and `ddmin` shrinker |
| `detwasm-types` | Shared deterministic primitives (`Seed64`, `DetRng`, `SimTimeNs`, `PageHash`, `TraceEntry`) |

## Platform Support

- **Linux:** `x86_64` (GNU and static musl) and `aarch64`
- **macOS:** Apple Silicon (`aarch64`) and Intel (`x86_64`, macOS 12+)
- **Windows:** `x86_64` via the portable 4 KiB chunk-diffing `TrackedRegion` backend (zero-VEH, bit-identical canonical `PageTree` hashes)

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## Documentation

- [`examples/README.md`](examples/README.md) — runnable end-to-end simulation examples (clock-drift split-brain, WAL/SSTable hard-link crash recovery, Pathfinder double-crash, and guided swarm / ProbDD benchmarks)
- [`SPEC.md`](SPEC.md) — determinism invariants, snapshot engine, VFS/socket semantics, and trace formats
- [`COMPATIBILITY.md`](COMPATIBILITY.md) — WASI 0.1 / 0.2 / 0.3 support matrix and guarantee tiers
- [`CHANGELOG.md`](CHANGELOG.md) — version history
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — local setup, determinism rules, and PR checklist

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

## New in v0.3.0

- **4 KiB CoW Multiverse Counterfactual Causality (`detwasm blame`)**: Forks independent counterfactual futures from CoW checkpoints along a failing seed, binary-refines the steepest `Delta P(bug)` cliff down to a `<= 2`-step causal window, extracts exact `TraceEntry` events and byte-exact Wasm memory/global diffs, and exports an inline SVG HTML report (`--html-report`).
- **Merkle Explicit-State Model Checker (`detwasm explore`)**: BFS/DFS snapshot-tree exploration over unmodified `.wasm` binaries using explicit semantic fault/schedule actions (`Normal`, `DropBurst`, `PartitionNode`, `HealPartitions`, `CrashRestart`, `UrwSchedule`, `PctcpSchedule`) and canonical `protocol_state_hash` deduplication.
- **Zero-Source-Change AFL++ Edge-Pair + CmpLog Instrumentation (`--coverage --guided`)**: Stack-invariant load-time Wasm bytecode rewriting (`(prev_loc >> 1) ^ cur_loc` + `i32`/`i64` operand-distance `CmpLog`) with exact zero-fuel-perturbation refunds and `cov_prev_loc` snapshot preservation.
- **TigerBeetle Storage Fault Atlas & Amnesia `fsyncgate`**: Persistent sector-seeded read bitrot, misdirected writes, crash-target corruption, `errseq_t` `fsync` `EIO` dirty-bit clearing, and `DiskLatencyModel` across WASI 0.1/0.2/0.3 (`--read-bitrot-ppm`, `--write-misdirect-ppm`, `--fsync-eio-ppm`, `--crash-corrupt-ppm`, `--disk-fail-slow`).
- **ASPLOS '25 URW Scheduler, ProbDD Shrinking & Native Adya/Elle Isolation Checker**: `--scheduler urw`, `--shrinker probdd`, and `--check-isolation` (G0/G1a/G1b/G1c/G2-item/G2) over multi-op `TXN` logs.
