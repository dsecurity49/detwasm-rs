# Contributing to detwasm-rs

Thanks for helping improve `detwasm-rs`!

## Local Setup

Install the Rust linting/formatting tools and WebAssembly targets:

```sh
rustup component add clippy rustfmt
rustup target add wasm32-unknown-unknown wasm32-wasip1 wasm32-wasip2 wasm32-wasip3
```

## Core Rules

1. **No non-deterministic std types in library crates:**  
   `clippy.toml` and `#![deny(clippy::disallowed_types)]` ban `HashMap`, `HashSet`, `SystemTime`, and `Instant`. Use `BTreeMap`, `BTreeSet`, and `SimTimeNs` instead.
2. **Keep `wasmtime` inside `detwasm-runtime`:**  
   All other crates (`detwasm-types`, `detwasm-snap`, `detwasm-sim`, `detwasm-verify`, `detwasm-sansio`, `detwasm-cli`) should stay independent of `wasmtime`.
3. **No host OS I/O runtimes:**  
   Do not add `tokio`, `cap-std`, `mio`, or `socket2` to `detwasm-runtime`. All guest time, disk, and socket operations must go through the virtual implementations.
4. **Keep modules organized by domain:**  
   Put code in the module that owns that feature (for example: `vfs.rs` for disk, `sockets.rs` for networking, `faults.rs` for fault injection, `scheduler.rs` for scheduling) rather than mixing unrelated domains into one file.

## Before Opening a Pull Request

Run all checks locally:

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps
cargo test --locked --workspace
```
