# Changelog

All notable changes to `detwasm-rs` are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] (0.1.0)

### Core Simulator
- Single-threaded discrete-event scheduler with domain-separated `ChaCha8` PRNGs and incarnation fencing.
- `mprotect` dirty-page CoW snapshots with 4 KiB BLAKE3 `PageTree` and shrink-on-restore.
- Binary `.dettrace` / `.dettrace.zst` traces and BLAKE3-verified `.detrepro` artifacts.
- Porcupine linearizability oracle, `EventuallyOracle`, parallel `--stop-on-first` swarm, and CoW `ddmin` shrinker.
- Compile-time bans on `HashMap`, `HashSet`, `SystemTime`, `Instant`, and `thread_rng` (`clippy.toml`).

### WASI 0.1, 0.2 & 0.3 Virtual Host
- Pure-Rust deterministic WASI Preview 1 (`wasi_snapshot_preview1`, `detwasm wasip1`) core module host for Go/Zig/C/Rust.
- Pure-Rust, zero-Tokio WASI 0.2.12 and WASI 0.3.0 (`Store::run_concurrent`) hosts sharing `wasi_core`.
- Crash-consistent `DetVfs` with 512-byte torn writes, parent-dir `fsync`, `ENOSPC`, and `errseq_t` `EIO`.
- Deterministic VFS timestamps (`set_times` / `set_times_at`), symlinks (`symlink_at` / `readlink_at` / `SYMLINK_FOLLOW`), and loop detection (`ELOOP`).
- Native Linux differential POSIX conformance tests passing byte-for-byte on both WASI 0.2 and WASI 0.3.
- Virtual IPv4/IPv6 TCP/UDP/DNS hub (`DetSocketHub`) with per-socket options, backpressure, latency, and partitions.
- Unmodified `tokio` 1.51+ (`current_thread` + `tokio::net`) and `std::net::UdpSocket` multi-node E2E clusters.

### CLI, Harness & SDK
- Unified `detwasm cluster` runner for WASI 0.2/0.3 with `--seeds`, `--fuzz-faults`, and portable `--shrink-out`.
- `ClusterTestHarness` in `detwasm-runtime::harness` for in-process `cargo test` determinism checks.
- `#![no_std]` `detwasm-sansio` SDK with `export_det_state_machine!` and `std`-gated `MockHost`.
- 5-target Linux/macOS release workflow (`x86_64/aarch64` GNU, `x86_64` musl static, Apple Silicon/Intel) with `SHA256SUMS.txt`.
