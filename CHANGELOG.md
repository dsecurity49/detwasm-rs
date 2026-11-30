# Changelog

All notable changes to `detwasm-rs` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased] (0.1.0)

### Added
- **Core Actor Simulator (`detwasm-types`, `detwasm-snap`, `detwasm-sim`, `detwasm-runtime`, `detwasm-verify`)**:
  - Single-threaded discrete-event scheduler with domain-separated `ChaCha8` PRNG streams, incarnation fencing, and compile-time bans on ambient non-determinism (`clippy.toml`).
  - `mprotect` dirty-page write barrier, canonical 4 KiB 64-ary BLAKE3 `PageTree`, and shrink-on-restore for linear memory and `funcref` tables.
  - Binary `.dettrace` + `.dettrace.zst` zstd sidecar traces, BLAKE3-verified `.detrepro` artifacts, Porcupine `LinearizabilityOracle`, `EventuallyOracle`, deterministic `--stop-on-first` parallel swarm, and 3-phase CoW-accelerated `ddmin` fault shrinker.
- **WASI Preview 2 Virtual Host (`detwasm-runtime::wasi_p2`, `DetVfs`, `DetSocketHub`)**:
  - Pure-Rust, zero-Tokio WASI 0.2.12 virtual host for unmodified `wasm32-wasip2` components (including `tokio` 1.51+ `current_thread` + `tokio::net`).
  - Two-tier crash-consistent `DetVfs` with descriptor permission enforcement, ALICE parent-directory `fsync`, 512-byte torn writes, `ENOSPC`, `errseq_t` `EIO`, and native host-OS differential POSIX conformance tests.
  - IPv4 + IPv6 virtual TCP/UDP/DNS hub (`DetSocketHub`) with bounded receive-buffer backpressure, virtual TCP latency (`FIN`-after-data ordering), node isolation, directional link partitions, and scheduled `PowerLossCrash` restarts.
- **WASI 0.3.0 Virtual Host (`detwasm-runtime::wasi_p3`, `DetWasiP3Cluster`)**:
  - Pure-Rust, zero-Tokio WASI 0.3.0 adapter over `wasi_core`, `DetVfs`, and `DetSocketHub` using Wasmtime 50 `component-model-async` (`Store::run_concurrent`), supporting clocks, random, CLI streams, filesystem (with native differential conformance), IPv4/IPv6 TCP/UDP/DNS, and multi-node clusters.
- **Unified Cluster Runner, `cargo test` Harness & Sans-I/O SDK**:
  - `detwasm cluster` CLI supporting both WASI 0.2 and WASI 0.3 manifests (`wasi_version` / `--wasi`), parallel multi-seed swarm mode (`--seeds`, `-j`, `--stop-on-first`), seed-derived `--fuzz-faults`, Porcupine KV linearizability checks, and portable `--shrink-out`.
  - `ClusterTestHarness` in `detwasm-runtime::harness` for in-process `cargo test` determinism and multi-seed checks across WASI 0.2 and WASI 0.3.
  - `#![no_std]`, zero-dependency `detwasm-sansio` SDK (`DetStateMachine`, `export_det_state_machine!`, plus `std`-gated `MockHost` for native unit tests) for compiling protocol cores to `wasm32-unknown-unknown`.
  - Declarative `WasiClusterFault::{SetDiskQuota, InjectNextSyncEio}` faults wired across both `DetWasiP2Cluster` and `DetWasiP3Cluster`.
  - Unmodified `tokio` 1.51+ (`current_thread` + `tokio::net`) and `std::net::UdpSocket` multi-node IPv4/IPv6 E2E coverage across both WASI 0.2 and WASI 0.3.
