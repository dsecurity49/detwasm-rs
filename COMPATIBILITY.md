# DetWasm Compatibility & Guarantees Matrix

This document states exactly which WebAssembly, WASI, networking, storage, and determinism guarantees are currently implemented and tested in `detwasm-rs` `0.2.0`.

## 1. Determinism Guarantee Tiers

| Guarantee | Status | Scope |
| :--- | :--- | :--- |
| **Repeatability** | **Implemented & Tested** | Identical `(Seed64, wasm_bytes, workload, fault_config)` reproduces identical BLAKE3 memory/VFS/socket/trace hashes on the same platform & Wasmtime version (`50.0.3`). |
| **Portable Replay** | **Implemented & Tested** | `.detrepro` verifies the guest binary's BLAKE3 digest before replaying or shrinking (`--wasm` allows pointing to a local binary copy). |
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
| `wasi:filesystem/{preopens, types}` | **Implemented (Subset)** | Backed by two-tier `DetVfs` with enforced descriptor capability flags (`READ`, `WRITE`, `MUTATE_DIRECTORY`), `sync`/`sync_data` durability boundary, and 512 B torn-write crash injection. `set_times` and `advise` are deterministic no-ops; symlinks and hard links return `ErrorCode::Unsupported`. |
| `wasi:sockets/{tcp, tcp-create-socket, udp, udp-create-socket, network, instance-network, ip-name-lookup}` | **Implemented (IPv4 Subset)** | Multi-step WASI 0.2 TCP & UDP FSMs backed by `DetSocketHub` with node isolation, directional link partitions, and `crash_node` `ConnectionReset`. IPv6 returns `ErrorCode::NotSupported`; `ip-name-lookup` resolves `"localhost"` / `"127.0.0.1"`. |

## 3. WASI 0.3 Strategy

WASI 0.3 introduces native Component Model async operations replacing Preview 2 `wasi:io/poll` and stream abstractions. DetWasm keeps its simulation kernel (`detwasm-types`, `detwasm-snap`, `detwasm-sim`, `detwasm-verify`) independent of WIT interface generations so Preview 2 (`detwasm-runtime::wasi_p2`) can remain supported alongside a future dedicated WASI 0.3 adapter without rewriting the scheduler, VFS, or verification layer.
