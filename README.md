# detwasm-rs

**Test distributed and storage systems reliably in a deterministic WebAssembly sandbox.**

Distributed bugs—like split-brain leaders, grey network slowdowns, dropped `fsync` writes, or corrupted files after a sudden power loss—are hard to reproduce because real clocks, networks, and thread schedulers change every run.

`detwasm-rs` runs multi-node WebAssembly programs and WASI services on a single thread from a fixed seed. It controls virtual time, randomness, networking, and disk I/O so you can inject crashes, partitions, slow links, and storage faults—then replay any failure bit-for-bit, shrink it down to the smallest fault sequence, and export CI reports.

No virtual machines, kernel modules, or root access required.

## Install

**From crates.io:**

```sh
cargo install detwasm-cli
# Optional: include the localhost time-travel Studio UI (`detwasm studio`)
cargo install detwasm-cli --features studio
```

**Prebuilt binaries:**  
Download binaries for Linux (`x86_64`, `aarch64`), macOS (Apple Silicon and Intel), or Windows (`x86_64`) from [GitHub Releases](https://github.com/dsecurity49/detwasm-rs/releases).

**From source:**

```sh
git clone https://github.com/dsecurity49/detwasm-rs.git
cd detwasm-rs
cargo build --release --locked -p detwasm-cli
```

If you are compiling Rust guests to WebAssembly, install the targets you use:

```sh
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Quick Start

### 1. Scaffold and validate a cluster

```sh
detwasm init my-cluster
detwasm validate my-cluster/cluster.json
```

### 2. Verify a single WASI program is deterministic

Compile a standard Rust program to WASI and verify two runs with the same seed produce identical output and state:

```rust
fn main() {
    println!("hello from detwasm");
}
```

```sh
rustc --target wasm32-wasip2 hello.rs -o hello.wasm
detwasm wasip2 hello.wasm --seed 42 --check-determinism
```

### 3. Catch and shrink a multi-node crash bug

This repo includes a sample key-value service that skips `fsync`, losing committed data on power loss. Sweep seeds in parallel, shrink the failing fault sequence, and export CI artifacts:

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

detwasm cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism \
  --shrink-out min.json --sarif report.sarif.json --triage-bundle triage.json

detwasm cluster min.json --check-determinism
```

### 4. Fuzz, shrink, replay, and debug a protocol actor

```sh
# Coverage-guided swarm search saving a reproducible .detrepro bundle
detwasm swarm guests/kv_raft.wasm --guided --coverage --seeds 200 -j 4 \
  --stop-on-first --out fail.detrepro --sarif swarm.sarif.json --triage-bundle triage.json

# Shrink the fault sequence while preserving the failure
detwasm shrink fail.detrepro -o min.detrepro

# Inspect bundle metadata and resolved DWARF / Wasm symbols
detwasm inspect min.detrepro --json

# Replay with an interactive HTML audit report and Perfetto timeline
detwasm replay min.detrepro --html-report audit.html --perfetto trace.pftrace

# Explore alternative schedules / fault branches from checkpoints
detwasm explore --wasm guests/kv_raft.wasm --strategy beam:16 --max-depth 5

# Optional interactive time-travel debugger (requires `--features studio`)
detwasm studio guests/kv_raft.wasm --workspace-root . --seed 145
```

## What It Simulates & Checks

- **Deterministic execution:** Controls virtual clocks (including per-node skew and drift), seeded random streams, single-threaded event scheduling, and instruction fuel so any run replays identically across machines.
- **Fault injection:** Injects node crashes and restarts, network partitions, rolling link clogs, asymmetric packet drops, jitter, bandwidth throttling, slow-loris reads, `ext4`/`xfs`-style crash reordering, lying `fsync`, torn sector writes, `ENOSPC`/`EIO`, silent bitrot, and crash-during-recovery cuts.
- **Automated checking:** Combines coverage-guided multi-seed fuzzing, state-tree search, and adversarial event scheduling with safety, linearizability, transactional isolation, crash-consistency, and fair-recovery liveness checks.
- **Shrinking & diagnostics:** Minimizes failing runs to short reproducers, pinpoints the step window where a bug becomes likely or where two builds diverge, and exports Perfetto traces, HTML reports, SARIF 2.1.0, compact triage bundles, or an opt-in Studio timeline UI.

## Supported Targets & Platforms

| Target | CLI Commands | Typical Languages |
| :--- | :--- | :--- |
| **WASI Preview 1** (`wasm32-wasip1`) | `detwasm wasip1` | Go, Zig, C/C++ (`wasi-sdk`), TinyGo, Rust |
| **WASI Preview 2** (`wasm32-wasip2`) | `detwasm wasip2`, `detwasm cluster`, `detwasm pathfinder` | Rust (`std::fs`, `std::net`, single-threaded `tokio`), TinyGo |
| **WASI 0.3** (`wasm32-wasip3`) | `detwasm wasip3`, `detwasm cluster --wasi p3` | Rust async WASI 0.3 components |
| **Core Wasm Actor** (`wasm32-unknown-unknown`) | `detwasm run`, `swarm`, `shrink`, `replay`, `explore`, `blame`, `bisect`, `studio` | Protocol cores built with `detwasm-sansio` or raw Wasm exports |

Runs on **Linux** (`x86_64`, `aarch64`), **macOS** (Apple Silicon and Intel, macOS 12+), and **Windows** (`x86_64`).

## Project Layout

| Crate | Purpose |
| :--- | :--- |
| `detwasm-cli` | CLI tool and library (`init`, `validate`, `inspect`, CI triage/SARIF export, opt-in `studio`) |
| `detwasm-runtime` | Deterministic Wasmtime host, virtual disk/network, WASI 0.1/0.2/0.3 bindings, and test harness |
| `detwasm-sim` | Single-threaded event simulator, clocks, schedulers, and memory pressure handling |
| `detwasm-snap` | Cross-platform 4 KiB dirty-page snapshots, delta compression, and state hashing |
| `detwasm-verify` | Swarm search, state exploration, fault shrinking, formal oracles, Perfetto, and HTML reports |
| `detwasm-sansio` | Zero-dependency `#![no_std]` helper crate for deterministic guest state machines |
| `detwasm-types` | Shared IDs, clocks, seeded RNG, trace events, and error types |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p detwasm-cli --all-targets --features studio -- -D warnings
cargo test --locked --workspace
```

## More Docs

- [`examples/README.md`](examples/README.md) — five runnable examples you can execute right away
- [`COMPATIBILITY.md`](COMPATIBILITY.md) — platform, snapshot backend, and WASI feature support
- [`SPEC.md`](SPEC.md) — architecture, determinism guarantees, virtual I/O, and CLI exit codes
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — setup, determinism rules, and PR checklist
- [`CHANGELOG.md`](CHANGELOG.md) — release history

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
