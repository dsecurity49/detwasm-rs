# Contributing to detwasm-rs

Thanks for helping improve `detwasm-rs`!

## Local Setup

Install formatting/lint tools and the WebAssembly targets used by the test suite:

```sh
rustup component add clippy rustfmt
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Where Things Live

- `crates/detwasm-types` — shared IDs, clocks, seeded RNG, trace events, and error types
- `crates/detwasm-sansio` — `#![no_std]` guest SDK and WIT contract (`wit/detwasm-sim.wit`)
- `crates/detwasm-snap` — 4 KiB page trees, dirty-page tracking, XOR deltas, and snapshot store
- `crates/detwasm-sim` — discrete-event simulator, clocks, schedulers, and memory survival
- `crates/detwasm-runtime` — Wasmtime host, bytecode instrumentation, `vfs`, `sockets`, and WASI 0.1/0.2/0.3
- `crates/detwasm-verify` — swarm search, exploration, shrinking, formal oracles, and report/Perfetto export
- `crates/detwasm-cli` — CLI subcommands, triage/SARIF export, and opt-in `studio`

## Core Rules

1. **Keep library crates strictly deterministic:**  
   `clippy.toml` and `#![deny(clippy::disallowed_types)]` forbid `HashMap`, `HashSet`, `SystemTime`, `Instant`, and `rand::thread_rng` in library code. Use ordered types (`BTreeMap`, `BTreeSet`), `SimTimeNs`, and seeded `DetRng`/`OrthogonalPrf` streams instead—and never let host OS metrics (such as RSS or wall time) affect simulation steps.
2. **Isolate `wasmtime` inside `detwasm-runtime`:**  
   All other crates stay independent of the Wasm engine, and `detwasm-sansio` must continue building cleanly on `wasm32-unknown-unknown --no-default-features`.
3. **No host async/I/O runtimes in the simulator:**  
   Do not add `tokio`, `cap-std`, `mio`, or `socket2` to host crates. Guest clocks, disk, and sockets must route through `DetVfs` and `DetSocketHub`.
4. **Preserve replay compatibility & domain boundaries:**  
   Keep features in their owning modules (`vfs.rs`, `sockets.rs`, `faults.rs`, `scheduler.rs`, etc.), and keep schema/RNG versioning backward-compatible when loading v1 `.detrepro`, `.dettrace`, or `DetRngState` artifacts.

## Before Opening a Pull Request

Run the verification suite locally with `--locked`:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p detwasm-cli --all-targets --features studio -- -D warnings
cargo check --locked -p detwasm-sansio --target wasm32-unknown-unknown --no-default-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
cargo test --locked --workspace
```
