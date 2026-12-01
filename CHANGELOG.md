# Changelog

All notable changes to `detwasm-rs` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-01

Initial pre-release of `detwasm-rs`.

### Added
- Deterministic Wasmtime 50 core actor simulator with `mprotect` copy-on-write snapshots, `.detrepro` replay artifacts, `.dettrace` diffing, Porcupine linearizability checks, parallel swarm search, and `ddmin` fault shrinking (`detwasm run`, `swarm`, `replay`, `shrink`, `diff`).
- Pure-Rust, zero-Tokio WASI Preview 1 (`detwasm wasip1`), Preview 2 (`detwasm wasip2`, `detwasm cluster`), and WASI 0.3 (`detwasm wasip3`, `detwasm cluster --wasi p3`) virtual hosts.
- Crash-consistent virtual filesystem (`DetVfs`) with 512-byte torn writes, parent-directory `fsync` rules, `ENOSPC` quotas, `EIO` injection, timestamps, symlinks, and native Linux differential conformance tests.
- Virtual IPv4/IPv6 TCP, UDP, and DNS networking (`DetSocketHub`) with per-socket options, backpressure, latency, node isolation, link partitions, and `PowerLossCrash` restarts.
- `ClusterTestHarness` for running deterministic multi-seed cluster checks inside `cargo test`.
- `#![no_std]` `detwasm-sansio` SDK (with `std`-gated `MockHost`) for compiling protocol cores to `wasm32-unknown-unknown`.
- Cross-platform release workflow building 5 Linux and macOS targets with `SHA256SUMS.txt`.

### Known Limitations
- Unix-only (`Linux` and `macOS`); Windows support requires replacing POSIX `mprotect`/`sigaction` in `detwasm-snap`.
- WASI `link_at` (hard links) and `wasi:http` are not yet implemented.
