# detwasm-rs

**Test distributed systems reliably by running them in a deterministic WebAssembly sandbox.**

Distributed bugs—like split-brain leaders, grey network slowdowns, lying `fsync` drives, or corrupted files after a sudden power loss—are hard to reproduce because real clocks, networks, and threads behave differently every run.

`detwasm-rs` runs your multi-node WebAssembly services on a single thread from a fixed random seed. It controls time, randomness, networking, and disk I/O so you can inject crashes, partitions, grey failures, and disk faults—then replay any failing run bit-for-bit, shrink it down to the smallest sequence of faults, and export CI-ready SARIF and triage bundles.

No virtual machines, kernel modules, or special hardware needed.

## Install

**From crates.io:**

```sh
cargo install detwasm-cli
# Optional: enable the localhost time-travel Studio UI (`detwasm studio`)
cargo install detwasm-cli --features studio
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

### 1. Scaffold and validate a starter WASI cluster

```sh
detwasm init my-cluster
detwasm validate my-cluster/cluster.json
```

### 2. Run a single WASI program deterministically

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

### 3. Find and shrink a crash bug in a multi-node cluster

This repo includes a sample key-value service that skips `fsync`, causing data loss on power failure. You can search across seeds in parallel, shrink the failing run to a minimal reproducer, and emit SARIF 2.1.0 + a compact `<= 32 KiB` triage bundle:

```sh
rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

detwasm cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism \
  --shrink-out min.json --sarif report.sarif.json --triage-bundle triage.json

detwasm cluster min.json --check-determinism
```

### 4. Explore, shrink, replay, and debug a protocol actor

```sh
# Entropic coverage-guided swarm search saving a schema v2 .detrepro bundle
detwasm swarm guests/kv_raft.wasm --guided --coverage --seeds 100 -j 4 \
  --stop-on-first --out fail.detrepro --sarif swarm.sarif.json --triage-bundle triage.json

# Causal-cone Adaptive-Prior ProbDD shrinking
detwasm shrink fail.detrepro -o min.detrepro

# Inspect artifact metadata and DWARF / Wasm function symbols
detwasm inspect min.detrepro --json

# Replay with an interactive HTML report and Perfetto timeline
detwasm replay min.detrepro --html-report audit.html --perfetto trace.pftrace

# Beam-search state-tree exploration with bounded frontier memory
detwasm explore --wasm guests/kv_raft.wasm --strategy beam:16 --max-depth 5

# Optional interactive localhost time-travel debugger (built with `--features studio`)
detwasm studio guests/kv_raft.wasm --workspace-root . --seed 3
```

## Key Features (`v0.4.0`)

- **Deterministic time, clocks, and randomness:** Exact `i128` affine virtual clocks (no drift rounding errors), per-node skew and drift, isolated per-subsystem `ChaCha8` RNG streams, and a 64-way hierarchical radix timing wheel (`O(1)` schedule/pop).
- **High-density snapshots and time travel:** 3-tier dirty-page tracking (`mprotect` / `userfaultfd` / portable chunk-diff) with AVX2/NEON/scalar 4 KiB SIMD page operations, Depth-1 XOR delta slabs, 128-bit Zobrist hashes, Holzmann `SpinBitstate` deduplication, and Griewank `Revolve` checkpoint scheduling.
- **Realistic disk and network faults:**
  - `StrictPosix`, `Ext4Ordered` (zero-filled un-fsynced appends), and `XfsReorder` crash profiles plus lying `fsync` (`phantom_write_prob_ppm`), torn 512-byte writes, `ENOSPC`, `fsync` `EIO`, silent bitrot, misdirected writes, and double-crash `pathfinder`.
  - IPv4/IPv6 TCP, UDP, DNS, and deterministic HTTP/1.1 (`DetHttpRequest`/`DetHttpResponse`) with per-node loopback namespaces, FoundationDB `SwizzleClog` rolling clogs, and HotOS '17 grey failures (asymmetric drops, Pareto tail latency, slow-loris 1-byte trickles, and token-bucket throttling).
- **Fast Wasmtime 50 runtime & bounded fuzzing:** Optional Wasmtime pooling allocator, hoisted `InstancePre` (eliminating per-seed/per-crash linker rebuilds), bounded 4,096-slot CmpLog operand ring, and Apollo `1202`-style memory survival ladder with a 256 KiB reserve parachute.
- **Automated bug finding, checking, and CI triage:**
  - Entropic information-theoretic swarm search, `POS`/`DPOR`/`QL`/`PCTCP`/`URW` schedulers, Beam state-tree exploration (`2,048` live snapshot cap), and causal-cone Adaptive-Prior `ProbDD` shrinking.
  - Porcupine v2 key-partitioned linearizability checker, Elle v2 CSR transactional isolation checker (`G0`, `G1a`, `G1b`, `G1c`, `G-single`, `G2-item`, `GSIa`, `GSIb`, `GNonAdjacent`), and fair-recovery temporal liveness (`<>[] P`, `[]<> P`).
  - DWARF & Wasm `name` symbolization, SARIF 2.1.0 (`DETWASM001`–`DETWASM007`), bounded `<= 32 KiB` schema v2 `TriageBundle`, strict semantic CI exit codes (`0`, `1`, `2`, `10`, `11`, `12`, `13`), shell completions, and opt-in `detwasm studio`.

## Supported Targets & Languages

| Target | CLI Commands | Typical Languages |
| :--- | :--- | :--- |
| **WASI Preview 1** (`wasm32-wasip1`) | `detwasm wasip1` | Go, Zig, C/C++ (`wasi-sdk`), TinyGo, Rust |
| **WASI Preview 2** (`wasm32-wasip2`) | `detwasm wasip2`, `detwasm cluster`, `detwasm pathfinder` | Rust (`std::fs`, `std::net`, single-threaded `tokio`), TinyGo (`guests/tinygo_wasip2_kv`) |
| **WASI 0.3** (`wasm32-wasip3`) | `detwasm wasip3`, `detwasm cluster --wasi p3` | Rust async WASI 0.3 components |
| **Core Wasm Actor** (`wasm32-unknown-unknown`) | `detwasm run`, `swarm`, `shrink`, `replay`, `explore`, `blame`, `bisect`, `studio` | Protocol cores built with `detwasm-sansio` or raw Wasm exports |

## Platforms

- **Linux:** `x86_64` (GNU and static musl) and `aarch64`
- **macOS:** Apple Silicon (`aarch64`) and Intel (`x86_64`, macOS 12+)
- **Windows:** `x86_64`

## Project Layout

Only `detwasm-runtime` depends on `wasmtime`; all other crates stay independent of the Wasm engine and free of host `tokio`.

| Crate | Purpose |
| :--- | :--- |
| `detwasm-cli` | The `detwasm` library + CLI (`init`, `inspect`, `validate`, `completions`, SARIF/DWARF/TriageBundle, opt-in `studio`) |
| `detwasm-runtime` | Deterministic Wasmtime engine, hoisted `WasmActorBlueprint`, `DetVfs`, `DetSocketHub`, WASI 0.1/0.2/0.3 hosts, and test harness |
| `detwasm-sim` | Single-threaded radix-wheel simulator, `SurvivalLadder`, `POS`/`DPOR`/`QL`/`PCTCP`/`URW` schedulers, and exact affine clocks |
| `detwasm-snap` | 3-tier snapshot engine, SIMD 4 KiB page ops, `XorDelta4K` + `CasSlabArena`, `SpinBitstate`, `Revolve`, and Merkle page tree |
| `detwasm-verify` | Entropic swarm, Beam explorer, Adaptive-Prior ProbDD shrinker, Porcupine v2, Elle v2, liveness, Perfetto, and HTML reports |
| `detwasm-sansio` | Zero-dependency `#![no_std]` helper crate for writing testable protocol state machines |
| `detwasm-types` | Shared deterministic IDs, clocks, seeded RNG, `TraceEntry`/`TraceEntryV2`, and error types |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p detwasm-cli --all-targets --features studio -- -D warnings
cargo test --locked --workspace
```

## More Docs

- [`examples/README.md`](examples/README.md) — five runnable examples you can execute right away
- [`COMPATIBILITY.md`](COMPATIBILITY.md) — platform and WASI feature support matrix
- [`SPEC.md`](SPEC.md) — how determinism, snapshots, virtual I/O, traces, and exit codes work under the hood
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — setup, determinism rules, and PR checklist
- [`CHANGELOG.md`](CHANGELOG.md) — release history

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
