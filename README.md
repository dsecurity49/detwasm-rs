# detwasm-rs

**Test distributed systems reliably by running them in a deterministic WebAssembly sandbox.**

Distributed bugs—like split-brain leaders, dropped messages, or corrupted files after a sudden power loss—are hard to reproduce because real clocks, networks, and threads behave differently every run.

`detwasm-rs` runs your multi-node WebAssembly services on a single thread from a fixed random seed. It controls time, randomness, networking, and disk I/O so you can inject crashes, network partitions, and disk failures—then replay any failing run bit-for-bit and shrink it down to the smallest sequence of faults that triggers the bug.

No virtual machines, kernel modules, or special hardware needed.

## Install

**From crates.io:**

```sh
cargo install detwasm-cli
```

**Prebuilt binaries:**  
Download ready-to-run binaries for Linux (`x86_64`, `aarch64`), macOS (Apple Silicon and Intel), or Windows (`x86_64`) from [GitHub Releases](https://github.com/dsecurity49/detwasm-rs/releases).

**From source:**

```sh
git clone https://github.com/dsecurity49/detwasm-rs.git
cd detwasm-rs
cargo build --release --locked -p detwasm-cli
```

If you want to compile Rust programs to WebAssembly for testing, add the WASI targets you need:

```sh
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Quick Start

### 1. Run a single WASI program deterministically

Compile any standard Rust program to WASI and verify that two runs with the same seed produce identical output and state:

```rust
fn main() {
    println!("hello from detwasm");
}
```

```sh
rustc --target wasm32-wasip2 hello.rs -o hello.wasm
detwasm wasip2 hello.wasm --seed 42 --check-determinism
```

### 2. Find and shrink a crash bug in a multi-node cluster

This repo includes a sample key-value service that skips `fsync`, causing data loss on power failure. You can search across seeds in parallel and automatically shrink the failing run to a minimal reproducer:

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

# Search 8 seeds in parallel and save a minimal failing schedule to min.json
detwasm cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism --shrink-out min.json

# Replay the minimal failure anywhere
detwasm cluster min.json --check-determinism
```

### 3. Explore, shrink, replay, and debug a protocol actor

You can also run the included 3-node Raft actor (`guests/kv_raft.wasm`):

```sh
# Search for invariant violations and save a portable .detrepro file
detwasm swarm guests/kv_raft.wasm --guided --seeds 100 -j 4 --stop-on-first --out fail.detrepro

# Shrink the fault schedule to the smallest failing case
detwasm shrink fail.detrepro -o min.detrepro

# Replay with an interactive HTML report and Perfetto timeline
detwasm replay min.detrepro --html-report audit.html --perfetto trace.pftrace

# Compare two builds on the same seed to find where they diverge
detwasm bisect good.wasm bad.wasm --seed 1 --html-report bisect.html
```

## Key Features

- **Deterministic time and randomness:** Virtual clocks advance instantly (no real sleeping), support per-node clock skew and drift, and use seeded random streams isolated per node, network, disk, and fault injector.
- **Simulated networking:** In-memory IPv4 and IPv6 TCP, UDP, and DNS with configurable latency, backpressure, short reads, packet drops/duplicates, node isolation, and one-way link partitions.
- **Crash-consistent virtual disk:** Separates volatile page cache from durable storage so power-loss crashes drop unsynced writes and unsynced directory entries, and can inject torn 512-byte writes, full disks (`ENOSPC`), sync errors (`EIO`), silent bitrot, and slow I/O spikes.
- **Fast snapshots and time travel:** Copy-on-write memory snapshots (`mprotect` on Linux/macOS, 4 KiB chunk diffing on Windows) let you rewind clusters, explore branches, and diff memory byte-for-byte.
- **Automated bug finding and debugging:**
  - Multi-core seed search (`swarm`), coverage-guided search (`--guided --coverage`), and state-tree search (`explore`).
  - Automatic fault minimization (`shrink`) to reduce large failing runs to a few faults.
  - Built-in checkers for linearizability, transactional isolation, and bounded liveness.
  - Causal pinpointing (`blame`), binary trace diffing (`diff`, `bisect`), Perfetto timelines (`.pftrace`), and self-contained HTML reports (`--html-report`).

## Supported Targets & Languages

| Target | CLI Commands | Typical Languages |
| :--- | :--- | :--- |
| **WASI Preview 1** (`wasm32-wasip1`) | `detwasm wasip1` | Go, Zig, C/C++ (`wasi-sdk`), TinyGo, Rust |
| **WASI Preview 2** (`wasm32-wasip2`) | `detwasm wasip2`, `detwasm cluster`, `detwasm pathfinder` | Rust (`std::fs`, `std::net`, single-threaded `tokio`), TinyGo |
| **WASI 0.3** (`wasm32-wasip3`) | `detwasm wasip3`, `detwasm cluster --wasi p3` | Rust async WASI 0.3 components |
| **Core Wasm Actor** (`wasm32-unknown-unknown`) | `detwasm run`, `swarm`, `shrink`, `replay`, `explore`, `blame`, `bisect` | Protocol cores built with `detwasm-sansio` or raw Wasm exports |

## Limitations

- **Must compile to WebAssembly:** Services that depend directly on native C libraries (such as RocksDB or OpenSSL), OS threads, or `io_uring` cannot run directly inside `detwasm-rs` unless you isolate the protocol core using `detwasm-sansio`. If you need native Rust async simulation without Wasm, consider [turmoil](https://github.com/tokio-rs/turmoil) or [madsim](https://github.com/madsim-rs/madsim).
- **Single-threaded execution:** Multi-threaded Wasm (`wasm-threads`) is intentionally disabled to guarantee determinism.
- **No `wasi:http` host yet:** WASI CLI, clocks, random, filesystem, and TCP/UDP/DNS sockets are supported; HTTP host bindings are not yet included.
- **Windows snapshots:** Windows uses a portable 4 KiB chunk-diffing snapshot backend rather than OS `mprotect` write barriers, which produces identical hashes and behavior but scans active memory pages on each snapshot.

## Platforms

- **Linux:** `x86_64` (GNU and static musl) and `aarch64`
- **macOS:** Apple Silicon (`aarch64`) and Intel (`x86_64`, macOS 12+)
- **Windows:** `x86_64`

## Project Layout

Only `detwasm-runtime` depends on `wasmtime`; all other crates stay independent of the Wasm engine.

| Crate | Purpose |
| :--- | :--- |
| `detwasm-cli` | The `detwasm` command-line tool (`actor`, `wasi`, and diagnostic `tools` commands) |
| `detwasm-runtime` | Deterministic Wasmtime engine, actor runner, virtual filesystem, virtual sockets, WASI 0.1/0.2/0.3 hosts, and test harness |
| `detwasm-sim` | Single-threaded discrete-event cluster simulator, fault injection, and schedulers |
| `detwasm-snap` | Memory snapshot engine (Unix `mprotect` + portable chunk-diff) and 4 KiB Merkle page tree |
| `detwasm-verify` | Parallel/guided swarm, fault shrinker, safety/liveness/isolation checkers, trace I/O, Perfetto, and HTML reports |
| `detwasm-sansio` | Zero-dependency `#![no_std]` helper crate for writing testable protocol state machines |
| `detwasm-types` | Shared deterministic IDs, clocks, seeded RNG, trace entries, and error types |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## More Docs

- [`examples/README.md`](examples/README.md) — four runnable examples you can execute right away
- [`COMPATIBILITY.md`](COMPATIBILITY.md) — platform and WASI feature support matrix
- [`SPEC.md`](SPEC.md) — how determinism, snapshots, virtual I/O, traces, and exit codes work under the hood
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — setup, determinism rules, and PR checklist
- [`CHANGELOG.md`](CHANGELOG.md) — release history

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
