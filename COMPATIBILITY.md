# Compatibility Matrix

What `detwasm-rs` `0.4.0` supports across platforms, WASI versions, and CLI tooling.

## Determinism Guarantees

| Guarantee | Status | What It Means |
| :--- | :--- | :--- |
| **Repeatability** | Verified | The same seed, `.wasm` binary, workload, and fault config always produce identical memory, disk, socket, and trace hashes. |
| **Portable Replay** | Verified | Schema v2 `.detrepro` files (backward-compatible with v1) verify the exact BLAKE3 hash of the guest `.wasm` file before replaying; shrunk cluster manifests resolve paths from any working directory. |
| **Cross-Platform Parity** | Verified in CI | Linux (`x86_64` in CI; `aarch64` supported), macOS (Apple Silicon in CI; Intel supported), and Windows (`x86_64` in CI) produce matching canonical 4 KiB page-tree and state hashes. |

## Platform Snapshot Backends

| Platform | Snapshot Backend | Notes |
| :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | `mprotect` CoW (optional `PagemapScan` / portable fallback) | Uses `mprotect` + `SIGSEGV` dirty-page tracking with `PROT_NONE` guard pages, SIMD 4 KiB page ops, and XOR delta compression. |
| **macOS** (Apple Silicon, Intel, 12+) | `mprotect` CoW | Uses `mprotect` + `SIGBUS` dirty-page tracking; normalizes 16 KiB Apple Silicon pages to canonical 4 KiB snapshots. |
| **Windows** (`x86_64`) | Portable chunk-diff | Uses heap-backed SIMD 4 KiB chunk diffing with explicit Wasmtime bounds checks (no signal or VEH handlers). |

## WASI & Multi-Language Support

- **WASI Preview 1 (`detwasm wasip1`)**: Core module host for Go, Zig, C/C++, TinyGo, and Rust (`wasm32-wasip1`), backed by virtual clocks, seeded RNG, and crash-consistent virtual storage.
- **WASI 0.2.12 (`detwasm wasip2`, `detwasm cluster`)** and **WASI 0.3.0 (`detwasm wasip3`, `detwasm cluster --wasi p3`)**: Share the same virtual clock, filesystem, and virtual socket hub with zero host `tokio` dependency. Includes a TinyGo WASI 0.2 guest example (`guests/tinygo_wasip2_kv/`).

| Interface | WASI 0.2 | WASI 0.3 | Notes |
| :--- | :--- | :--- | :--- |
| **Clocks** (monotonic, wall, timezone) | Supported | Supported | Exact virtual clocks with configurable UTC epoch, per-node offset, and linear drift. |
| **Random** | Supported | Supported | Per-node seeded `ChaCha8` streams with domain separation. |
| **CLI & Stdio** (args, env, exit, stdio) | Supported | Supported | Captured in-memory stdio, `/` working directory, non-TTY terminal stubs. |
| **Filesystem** (files, dirs, stat, timestamps) | Supported | Supported | `strict`, `ext4`, `ext4-writeback`, and `xfs` crash profiles, lying `fsync`, torn 512B writes, quotas (`ENOSPC`), `EIO`, bitrot, misdirected writes, slow spikes, and double-crash `pathfinder`. |
| **Symlinks & Hard Links** | Supported | Supported | Symlink loop detection (`ELOOP`), shared inodes (`nlink`), and parent-directory `fsync` crash rules (hard links also work on WASI 0.1). |
| **Networking** (IPv4/IPv6 TCP, UDP, DNS, HTTP/1.1) | Supported | Supported | Optional per-node loopback isolation, rolling link clogs, asymmetric drops, heavy-tail Pareto latency, bandwidth limits, and slow-loris reads. |
| **Cluster Faults** | Supported | Supported | Node/link partitions, link clogs, power-loss crashes, disk quotas, next-sync `EIO`, and sector corruption. |
| **Interactive Studio** (`detwasm studio`) | Opt-in (`--features studio`) | Opt-in (`--features studio`) | Localhost HTTP + WebSocket UI with `?token=` auth and `--workspace-root` path confinement. |
| **Threads** (`wasm-threads`) | Unsupported | Unsupported | Disabled intentionally to preserve single-threaded determinism. |
