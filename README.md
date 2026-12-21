# detwasm-rs

[![CI](https://github.com/dsecurity49/detwasm-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/dsecurity49/detwasm-rs/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/detwasm-cli.svg)](https://crates.io/crates/detwasm-cli)
[![License](https://img.shields.io/badge/license-MIT%2FApache--2.0-blue.svg)](LICENSE-MIT)

Deterministic simulation testing for distributed and storage systems in WebAssembly.

`detwasm-rs` runs multi-node WebAssembly actors and WASI services on a single thread from a fixed 64-bit seed. It intercepts virtual clocks, RNG, TCP/UDP/HTTP networking, and crash-consistent disk I/O so you can inject crashes, partitions, slow links, and storage faults, then replay any failure bit-for-bit and shrink it to a minimal fault sequence.

Compared to native Rust simulators (`turmoil`, `madsim`), Wasmtime isolation tests unmodified Rust, Go, TinyGo, Zig, or C/C++ WASI binaries with fuel metering and 4 KiB CoW snapshots. Compared to Antithesis or Jepsen, it runs in `cargo test` and CI with no VMs, kernel modules, or root.

## Install

Requires **Rust 1.97+** (edition 2024, required by Wasmtime 51.0.2) when building the host CLI/workspace from source, and **Rust 1.85+** for Rust WASI guests.

```sh
cargo install detwasm-cli
# Optional: include the localhost time-travel Studio UI (`detwasm studio`)
cargo install detwasm-cli --features studio
```

Prebuilt binaries for Linux (`x86_64`, `aarch64`), macOS (Apple Silicon and Intel), and Windows (`x86_64`) are attached to [GitHub Releases](https://github.com/dsecurity49/detwasm-rs/releases). If you compile Rust guests to WebAssembly, add the targets you need:

```sh
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Quick Start

### 1. Scaffold and run a WASI cluster

Works immediately after `cargo install detwasm-cli` (no repo clone needed):

```sh
detwasm init my-cluster
cd my-cluster
cargo build --release --target wasm32-wasip2
detwasm validate cluster.json
detwasm cluster cluster.json --check-determinism
```

### 2. Catch and shrink a split-brain bug (from a repo clone)

```sh
git clone https://github.com/dsecurity49/detwasm-rs.git
cd detwasm-rs

detwasm swarm guests/kv_raft.wasm --guided --coverage --seeds 64 -j 4 \
  --stop-on-first --out fail.detrepro
detwasm shrink fail.detrepro -o min.detrepro
```

Example output:

```text
guided_swarm workers=4 executed=16/64 branches=0 champions=91 elapsed=99.1ms failures=1 hb_novelty=529 cov_edges=29/37 (78.4%) ...
  assertions: always_passed=0 always_failed=0 sometimes_reached=5 sometimes_unreached=0 unreachable_hit=0
  FAIL seed=6 steps=171 violation=[STALE_LEADER_SPLIT_BRAIN] Node 1 committed key=1 val=130 in stale term=1 AFTER Node 1 already committed val=121 in higher term=2 at t=671ms
  saved repro: fail.detrepro
shrink faults: 11 -> 5 | evals=53 | snapshots_cached=3 | steps_skipped_via_snap=0 | elapsed=115.0ms | saved=min.detrepro
```

From there, replay `min.detrepro` with `--html-report`, `--perfetto`, `--verbose-sink`, or `--export-rr`, or scrub a guest or manifest in `detwasm studio <guest.wasm|cluster.json>`. See [`docs/cli-guide.md`](docs/cli-guide.md) for the full CLI workflow, WASI crash-bug walkthroughs, and GitHub Action setup.

### 3. Run deterministic WASI clusters inside `cargo test`

```rust
use detwasm_runtime::harness::ClusterTestHarness;
use detwasm_types::{NodeId, Seed64};

#[test]
fn cluster_is_deterministic() {
    let wasm = std::fs::read("target/wasm32-wasip2/release/my_service.wasm").unwrap();
    let report = ClusterTestHarness::new(Seed64(42))
        .node(NodeId(0), wasm.clone(), vec!["--id=0".into()])
        .node(NodeId(1), wasm, vec!["--id=1".into()])
        .tcp_delay_ms(5)
        .assert_deterministic()
        .unwrap();
    assert!(report.outcomes.iter().all(|o| o.exit_code == 0));
}
```

## Supported Targets

| Target | Entry Points | Typical Languages |
| :--- | :--- | :--- |
| **WASI Preview 1** (`wasm32-wasip1`) | `detwasm wasip1`, `detwasm studio` | Go, Zig, C/C++ (`wasi-sdk`), TinyGo, Rust |
| **WASI Preview 2** (`wasm32-wasip2`) | `detwasm wasip2`, `detwasm cluster`, `detwasm pathfinder`, `detwasm studio` | Rust (`std::fs`, `std::net`, single-threaded `tokio`), TinyGo |
| **WASI 0.3** (`wasm32-wasip3`) | `detwasm wasip3`, `detwasm cluster --wasi p3`, `detwasm studio` | Rust async WASI 0.3 components (`wasi:http@0.3.0`) |
| **Core Wasm Actor** (`wasm32-unknown-unknown`) | `detwasm run`, `swarm`, `shrink`, `replay`, `explore`, `blame`, `bisect`, `studio` | Protocol cores using `detwasm-sansio` or raw Wasm exports |

## Limitations

- **Single-threaded guests only:** `wasm-threads` and shared linear memory are intentionally disabled so execution stays deterministic.
- **Compilation target:** Services must compile to WASI 0.1/0.2/0.3 or core WebAssembly; native C extensions or host OS syscalls outside WASI are not supported.
- **Overhead vs. native simulation:** Wasmtime execution and 4 KiB snapshotting add overhead compared to in-process Rust mocks, though `WasmActorBlueprint` and `TrackedRegionPool` amortize compilation and allocation across seeds.
- **Platform snapshot backends:** Linux (`mprotect`/`SIGSEGV` or `PAGEMAP_SCAN`) and macOS (`mprotect`/`SIGBUS`) use hardware dirty-page tracking; Windows uses portable 4 KiB chunk diffing without signal handlers.

## Project Layout

| Crate | Purpose |
| :--- | :--- |
| [`detwasm-cli`](crates/detwasm-cli) | CLI binary (`detwasm`), SARIF/triage exports, and opt-in `studio` UI |
| [`detwasm-runtime`](crates/detwasm-runtime) | Deterministic Wasmtime host, virtual disk/network, WASI 0.1/0.2/0.3, `ClusterTestHarness` |
| [`detwasm-sim`](crates/detwasm-sim) | Single-threaded event loop, exact virtual clocks, schedulers, memory survival |
| [`detwasm-snap`](crates/detwasm-snap) | 4 KiB page trees, dirty-page tracking, XOR deltas, `TrackedRegion` |
| [`detwasm-verify`](crates/detwasm-verify) | Swarm search, state exploration, `ProbDD`/`ddmin` shrinking, Porcupine/Elle oracles, reports |
| [`detwasm-sansio`](crates/detwasm-sansio) | Zero-dependency `#![no_std]` guest SDK and WIT contract |
| [`detwasm-types`](crates/detwasm-types) | Shared IDs, virtual time, seeded RNG, trace events, errors |

## Documentation

- [`docs/cli-guide.md`](docs/cli-guide.md) — CLI reference, WASI crash-bug walkthrough, Studio modes, fault injection, and GitHub Action CI setup
- [`examples/README.md`](examples/README.md) — five runnable Rust examples (clock drift, `fsync` crash, double-crash recovery, benchmarks, OSS harnesses)
- [`COMPATIBILITY.md`](COMPATIBILITY.md) — platform backends, WASI interface coverage, and determinism guarantees
- [`SPEC.md`](SPEC.md) — architecture, snapshot internals, virtual I/O semantics, and CLI exit codes
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — local setup, determinism rules, and PR verification commands
- [`CHANGELOG.md`](CHANGELOG.md) — release history

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
