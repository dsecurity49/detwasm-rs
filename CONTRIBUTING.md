# Contributing to DetWasm

Thanks for helping build `detwasm-rs`!

## Setup

```bash
rustup component add clippy rustfmt
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Non-Negotiable Determinism Rules

1. **No `HashMap`, `HashSet`, `SystemTime`, or `Instant` in library crates**: `clippy.toml` bans these types via `#![deny(clippy::disallowed_types)]`. Use `BTreeMap`, `BTreeSet`, and `SimTimeNs`.
2. **Keep `wasmtime` isolated to `detwasm-runtime`**: `detwasm-types`, `detwasm-snap`, `detwasm-sim`, `detwasm-verify`, and `detwasm-sansio`, and `detwasm-cli` must never depend on `wasmtime` directly.
3. **No ambient OS I/O crates**: Do not add `tokio`, `cap-std`, `mio`, or `socket2` to the runtime host.

## Pre-PR Verification Checklist

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace -- --nocapture
```
