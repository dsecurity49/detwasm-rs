# detwasm-rs

Deterministic distributed-systems simulator and replay runtime built on Wasmtime 50.

Run multi-node WebAssembly clusters in one thread with virtual clocks, fault injection, crash-consistent storage, and `mprotect` copy-on-write snapshots. Same seed, same binaries, bit-identical state — no KVM or kernel modules required.

## Quickstart

Catch and shrink a power-loss bug in a standard Rust TCP key-value service:

```sh
rustup target add wasm32-wasip2

rustc --edition=2021 --target=wasm32-wasip2 -O \
  guests/wasip2_kv_service/src/main.rs \
  -o guests/wasip2_kv_service/kv_service.wasm

# Swarm 8 seeds, verify determinism, and shrink to a minimal manifest
cargo run -p detwasm-cli -- cluster guests/wasip2_kv_service/cluster_buggy.json \
  --seeds 8 -j 4 --stop-on-first --check-determinism --shrink-out min.json

# Replay the 1-fault minimal reproducer
cargo run -p detwasm-cli -- cluster min.json --check-determinism
```

Or swarm the bundled 3-node Raft actor guest (`guests/kv_raft.wasm`):

```sh
cargo run -p detwasm-cli -- swarm guests/kv_raft.wasm \
  --seeds 100 -j 4 --stop-on-first --out fail.detrepro

cargo run -p detwasm-cli -- shrink fail.detrepro -o min.detrepro
cargo run -p detwasm-cli -- replay min.detrepro --export-json trace.json
```

## Execution Modes

| Mode | Commands | Target | Highlights |
| :--- | :--- | :--- | :--- |
| **Core Actor** | `run`, `swarm`, `shrink`, `replay`, `diff` | `wasm32-unknown-unknown` | `mprotect` CoW snapshots, `.detrepro` artifacts, `ddmin` shrinker |
| **WASI 0.1** | `wasip1` | `wasm32-wasip1` | Go (`GOOS=wasip1`), Zig, C (`wasi-sdk`), Rust core modules |
| **WASI 0.2** | `wasip2`, `cluster` | `wasm32-wasip2` | Unmodified `std::net`/`std::fs`/`tokio`, IPv4+IPv6, torn writes |
| **WASI 0.3** | `wasip3`, `cluster --wasi p3` | `wasm32-wasip3` | Native Component Model async (`Store::run_concurrent`), zero Tokio |

## When to Use DetWasm

- **Good fit:** WASI services (`std::net`, `std::fs`, `tokio` 1.51+ `current_thread`), Go/C/Zig WASI components, or native Rust services with a `detwasm-sansio` protocol core.
- **Not a fit:** Monolithic native binaries tightly coupled to `RocksDB`, `openssl-sys`, `io_uring`, or OS threads. Use Antithesis, `turmoil`, or `madsim` instead.

## Workspace Crates

Only `detwasm-runtime` depends on `wasmtime`; the rest are runtime-agnostic.

- `detwasm-types` — `Seed64`, domain-separated `ChaCha8` RNG, `SimTimeNs`, and 80-byte `TraceEntry`.
- `detwasm-snap` — `mprotect` dirty-page barrier, 4 KiB BLAKE3 `PageTree`, and `SnapshotStore`.
- `detwasm-sim` — `BinaryHeap` event loop, `VirtualNetwork`, incarnation fencing, and fault tapes.
- `detwasm-runtime` — Wasmtime 50 engine, `DetVfs`, `DetSocketHub`, and WASI 0.2/0.3 hosts.
- `detwasm-verify` — `.dettrace`/`.detrepro` I/O, Porcupine linearizability, parallel swarm, and `ddmin`.
- `detwasm-cli` — `detwasm` CLI with CI exit codes (`0` pass, `1` bug, `2` vacuous, `3` non-determinism).
- `detwasm-sansio` — `#![no_std]` zero-dependency SDK for compiling protocol cores to Wasm.

## Build & Verify

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## Docs

- [`SPEC.md`](SPEC.md) — determinism invariants, CoW snapshots, VFS/socket semantics, and trace formats.
- [`COMPATIBILITY.md`](COMPATIBILITY.md) — WASI 0.2 / 0.3 support matrix and guarantee tiers.
- [`CHANGELOG.md`](CHANGELOG.md) — release history and notable changes.
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — setup, determinism lints, and PR checklist.

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
