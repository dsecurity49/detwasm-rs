# Compatibility Matrix

What `detwasm-rs` `0.4.0` supports across platforms, WASI versions, and CLI tooling.

## Determinism Guarantees

| Guarantee | Status | What It Means |
| :--- | :--- | :--- |
| **Repeatability** | Verified | The same seed, `.wasm` binary, workload, and fault settings always produce identical memory, disk, socket, and trace hashes. |
| **Portable Replay** | Verified | Schema v2 `.detrepro` files (backward-compatible with v1) verify the exact BLAKE3 hash of the guest `.wasm` file before replaying; shrunk cluster manifests resolve paths from any working directory. |
| **Cross-Platform Parity** | Verified in CI | Linux (`x86_64`, `aarch64`), macOS (Apple Silicon, Intel), and Windows (`x86_64`) produce matching canonical 4 KiB page-tree hashes and 128-bit Zobrist digests. |

## Platform Snapshot Backends

| Platform | Snapshot Backend | Notes |
| :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | 3-tier dirty engine (`unix-mprotect-cow` / optional `userfaultfd` / portable) | Uses `mprotect` + `SIGSEGV` dirty-page tracking with `PROT_NONE` guard pages, AVX2/NEON 4 KiB SIMD page ops, and Depth-1 XOR delta slabs. |
| **macOS** (Apple Silicon, Intel, 12+) | `unix-mprotect-cow` | Uses `mprotect` + `SIGBUS` dirty-page tracking; normalizes 16 KiB hardware pages to 4 KiB snapshots with NEON/AVX2 SIMD ops. |
| **Windows** (`x86_64`) | `portable-chunk-diff` | Uses heap-backed 4 KiB SIMD chunk diffing with explicit Wasmtime bounds checks (no signal/VEH handlers). |

## WASI & Multi-Language Support

- **WASI Preview 1 (`detwasm wasip1`)**: Core module host for Go, Zig, C/C++, TinyGo, and Rust (`wasm32-wasip1`), backed by the virtual clock, seeded RNG, and crash-consistent virtual filesystem.
- **WASI 0.2.12 (`detwasm wasip2`, `detwasm cluster`)** and **WASI 0.3.0 (`detwasm wasip3`, `detwasm cluster --wasi p3`)**: Both share the same virtual clock, virtual filesystem, and virtual socket hub with zero host `tokio` runtime. Includes a TinyGo `-target=wasip2` harness (`guests/tinygo_wasip2_kv/`).

| Interface | WASI 0.2 | WASI 0.3 | Details |
| :--- | :--- | :--- | :--- |
| **Clocks** (monotonic, wall, timezone) | Supported | Supported | Exact `i128` affine virtual clocks with fixed UTC epoch (`1_700_000_000`), per-node offset, and drift. |
| **Random** | Supported | Supported | Per-node seeded `ChaCha8` random streams plus orthogonal PRF seed derivation. |
| **CLI & Stdio** (args, env, exit, stdin/out/err) | Supported | Supported | In-memory captured stdio, working directory `/`, non-TTY terminal stubs. |
| **Filesystem** (files, dirs, stat, timestamps) | Supported | Supported | `StrictPosix`, `Ext4Ordered`, and `XfsReorder` crash profiles; lying `fsync` (`phantom_write_prob_ppm`), 512-byte torn writes, quotas (`ENOSPC`), `EIO`, bitrot, misdirected writes, slow spikes, and double-crash `pathfinder`. |
| **Symlinks & Hard Links** | Supported | Supported | Symlink loop detection (`ELOOP`), shared inodes (`nlink`), and parent-directory `fsync` crash rules (hard links also supported in WASI 0.1). |
| **Networking** (IPv4/IPv6 TCP, UDP, DNS, HTTP/1.1 model) | Supported | Supported | Per-node loopback namespaces (`NodeNetNs`), TCP RFC state tracking, `SwizzleClog`, HotOS '17 grey failures (asymmetric drop, Pareto tail latency, slow-loris 1-byte reads, token-bucket throttling), and `DetHttpRequest`/`DetHttpResponse`. |
| **Cluster Faults** | Supported | Supported | `PartitionNode`, `LinkPartition`, `ClogLink`, `PowerLossCrash`, `SetDiskQuota`, `InjectNextSyncEio`, and `CorruptDiskSector`. |
| **Interactive Studio** (`detwasm studio`) | Opt-in (`--features studio`) | Opt-in (`--features studio`) | Zero-Tokio localhost HTTP + RFC 6455 WebSocket server with 128-bit `?token=` auth and `--workspace-root` confinement. |
| **Threads** (`wasm-threads`) | Unsupported | Unsupported | Disabled by design to preserve single-threaded determinism. |
