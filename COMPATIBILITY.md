# DetWasm Compatibility & Guarantees Matrix

This document states which WebAssembly, WASI, networking, storage, and determinism guarantees are currently implemented and verified in `detwasm-rs` `0.1.0`.

## 1. Determinism Guarantee Tiers

| Guarantee | Status | Scope |
| :--- | :--- | :--- |
| **Repeatability** | **Implemented & Tested** | Identical `(Seed64, wasm_bytes, workload, fault_config)` reproduces identical BLAKE3 memory, VFS, socket, and trace hashes on the same platform and Wasmtime version (`50.0.3`). |
| **Portable Replay** | **Implemented & Tested** | `.detrepro` verifies the guest binary's BLAKE3 digest before replaying or shrinking (`--wasm` overrides the stored path). Shrunk cluster manifests resolve relative component paths so they replay from any directory. |
| **Cross-Platform Equivalence** | **In CI Matrix** | Canonical 4 KiB BLAKE3 `PageTree`, NaN canonicalization, post-trap fuel sealing, and `ubuntu-latest` + `macos-latest` GitHub Actions CI. |

## 2. WASI Preview 2 (`wasi:cli/command@0.2.12`) Capability Matrix

| Interface | Status | Simulated Semantics / Limitations |
| :--- | :--- | :--- |
| `wasi:clocks/monotonic-clock` | **Implemented** | Driven strictly by virtual `SimTimeNs` (1 µs resolution). |
| `wasi:clocks/wall-clock` | **Implemented** | Fixed deterministic epoch `1_700_000_000` + `SimTimeNs`. |
| `wasi:clocks/timezone` | **Implemented** | Fixed UTC (`utc_offset = 0`, `"UTC"`). |
| `wasi:random/{random, insecure, insecure-seed}` | **Implemented** | Backed by domain-separated `ChaCha8Rng` (`DetRng`). |
| `wasi:io/{error, poll, streams}` | **Implemented** | Cooperative single-threaded fiber yielding via `DetWasiP2Cluster`; virtual timers advance `SimTimeNs` with zero wall-clock wait. |
| `wasi:cli/{environment, exit, stdin, stdout, stderr, terminal-*}` | **Implemented** | Deterministic args/env/cwd (`"/"`), captured stdio buffers, non-TTY terminals (`None`). |
| `wasi:filesystem/{preopens, types}` | **Implemented (Subset)** | Backed by two-tier `DetVfs` with enforced descriptor permissions (`READ`, `WRITE`, `MUTATE_DIRECTORY`), parent-directory `fsync` (ALICE model), 512 B torn writes, `ENOSPC`, `errseq_t` `EIO`, and host-OS differential conformance tests (`guests/wasip2_fs_conformance`). `set_times` and `advise` are deterministic no-ops; symlinks and hard links return `ErrorCode::Unsupported`. |
| `wasi:sockets/{tcp, tcp-create-socket, udp, udp-create-socket, network, instance-network, ip-name-lookup}` | **Implemented (IPv4 + IPv6)** | Multi-step WASI 0.2 TCP & UDP FSMs backed by `DetSocketHub` with per-socket IPv4/IPv6 family enforcement, wildcard bind (`0.0.0.0` / `[::]`), bounded TCP receive-buffer backpressure, virtual TCP latency (`FIN`-after-data ordering), node isolation, directional link partitions, and `crash_node` `ConnectionReset`. `ip-name-lookup` resolves `"localhost"` (IPv4 + IPv6) and literal IPv4/IPv6 addresses. |

## 3. WASI 0.3 (`@0.3.0`) Adapter Status

WASI 0.3 introduces native Component Model async operations (`async func`, `future<T>`, `stream<T>`) replacing Preview 2 `wasi:io/poll` and stream abstractions. DetWasm isolates its WASI-version-independent simulation primitives (`wasi_core`, `DetVfs`, `DetSocketHub`, `detwasm-types`, `detwasm-snap`, `detwasm-sim`, `detwasm-verify`) from WIT interface generations so Preview 2 (`wasi_p2`) and WASI 0.3 (`wasi_p3`) share the same deterministic core.

- **Implemented & Tested (`detwasm wasip3`, `DetWasiP3Cluster`, `wasi_p3.rs`, zero `tokio`)**: `wasi:clocks/{types, monotonic-clock, system-clock}@0.3.0` (native async `wait-for`/`wait-until` advancing `SimTimeNs`), `wasi:random/{random, insecure, insecure-seed}@0.3.0`, `wasi:cli/{environment, exit, types, stdin, stdout, stderr, terminal-*, run}@0.3.0` (`StreamReader`/`FutureReader`), `wasi:filesystem/{preopens, types}@0.3.0` backed by `DetVfs` (verified byte-for-byte against native Linux via differential conformance), and `wasi:sockets/{types, ip-name-lookup}@0.3.0` (IPv4 + IPv6 TCP/UDP/DNS) with cooperative multi-node `DetWasiP3Cluster` scheduling unmodified `tokio` 1.51+ (`current_thread` + `tokio::net`) and `std::net::UdpSocket` E2E clusters, and scheduled `WasiClusterFault` injection (`PartitionNode`, `LinkPartition`, `PowerLossCrash`, `SetDiskQuota`, `InjectNextSyncEio`).
