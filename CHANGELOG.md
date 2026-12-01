# Changelog

All notable changes to `detwasm-rs` are documented in this file.

## [0.1.1] - 2026-12-01
- Fixed Wasmtime linear-memory `PROT_NONE` reservation bounds in `DetMemoryCreator` so out-of-bounds guest accesses always trap with `MemoryOutOfBounds`.
- Fixed `FailureSignature::matches` to match exact `key=<N>` tokens instead of substrings.
- Fixed crates.io publish order, added idempotent publish checks, and added a `Publish Dry-Run` preflight gate to `release.yml`.
- Expanded workspace test coverage (57 → 136 tests) and added rustdoc (`#![warn(missing_docs)]` on core crates).

## [0.1.0] - 2026-12-01
- Deterministic Wasmtime 50 core actor simulator with `mprotect` CoW snapshots, parallel swarm search, `ddmin` fault shrinking, Porcupine linearizability checks, and `.dettrace`/`.detrepro` tooling.
- Pure-Rust, zero-Tokio deterministic WASI 0.1 (`wasip1`), 0.2.12 (`wasip2`), and 0.3.0 (`wasip3`) hosts.
- Crash-consistent virtual filesystem (`DetVfs`) with 512-byte torn writes, parent-dir `fsync` rules, `ENOSPC`/`EIO` injection, timestamps, and symlinks.
- Virtual IPv4/IPv6 TCP, UDP, and DNS networking (`DetSocketHub`) with backpressure, latency, partitions, and `PowerLossCrash` restarts.
- `ClusterTestHarness` for `cargo test`, `#![no_std]` `detwasm-sansio` SDK, and 5-target Linux/macOS release binaries.
- Known limits: Unix-only (Linux/macOS); WASI hard links (`link_at`) and `wasi:http` are not yet implemented.
