# Compatibility Matrix

What `detwasm-rs` `0.3.0` supports across platforms and WASI versions.

## Determinism Guarantees

| Guarantee | Status | What It Means |
| :--- | :--- | :--- |
| **Repeatability** | Verified | The same seed, `.wasm` binary, workload, and fault settings always produce identical memory, disk, socket, and trace hashes. |
| **Portable Replay** | Verified | `.detrepro` files check the exact BLAKE3 hash of the guest `.wasm` file before replaying; shrunk cluster manifests resolve paths from any working directory. |
| **Cross-Platform Parity** | Verified in CI | Linux (`x86_64`, `aarch64`), macOS (Apple Silicon, Intel), and Windows (`x86_64`) produce matching canonical 4 KiB page-tree hashes. |

## Platform Backends

| Platform | Snapshot Backend | Notes |
| :--- | :--- | :--- |
| **Linux** (`x86_64`, `aarch64`) | `unix-mprotect-cow` | Uses `mprotect` + `SIGSEGV` dirty-page tracking with `PROT_NONE` guard pages. |
| **macOS** (Apple Silicon, Intel, 12+) | `unix-mprotect-cow` | Uses `mprotect` + `SIGBUS` dirty-page tracking; normalizes 16 KiB hardware pages to 4 KiB snapshots. |
| **Windows** (`x86_64`) | `portable-chunk-diff` | Uses heap-backed 4 KiB chunk diffing with explicit Wasmtime bounds checks (no signal/VEH handlers). |

## WASI Support

- **WASI Preview 1 (`detwasm wasip1`)**: Core module host for Go, Zig, C/C++, TinyGo, and Rust (`wasm32-wasip1`), backed by the virtual clock, seeded RNG, and crash-consistent virtual filesystem.
- **WASI 0.2.12 (`detwasm wasip2`, `detwasm cluster`)** and **WASI 0.3.0 (`detwasm wasip3`, `detwasm cluster --wasi p3`)**: Both share the same virtual clock, virtual filesystem, and virtual socket hub with no host `tokio` runtime.

| Interface | WASI 0.2 | WASI 0.3 | Details |
| :--- | :--- | :--- | :--- |
| **Clocks** (monotonic, wall, timezone) | Supported | Supported | Virtual time with fixed UTC epoch (`1_700_000_000`), per-node offset, and clock drift. |
| **Random** | Supported | Supported | Per-node seeded `ChaCha8` random streams. |
| **CLI & Stdio** (args, env, exit, stdin/out/err) | Supported | Supported | In-memory captured stdio, working directory `/`, non-TTY terminal stubs. |
| **Filesystem** (files, dirs, stat, timestamps) | Supported | Supported | Descriptor permission checks, 512-byte torn writes, disk quotas (`ENOSPC`), sync errors (`EIO`), bitrot, slow I/O spikes, and crash-image enumeration. |
| **Symlinks & Hard Links** | Supported | Supported | Symlink loop detection (`ELOOP`), shared inodes (`nlink`), and parent-directory `fsync` crash rules (hard links also supported in WASI 0.1). |
| **Networking** (IPv4/IPv6 TCP, UDP, DNS) | Supported | Supported | Wildcard bind, receive-buffer backpressure, latency, jitter, short reads, link clogging, node isolation, directional partitions, and crash resets. |
| **Cluster Faults** | Supported | Supported | `PartitionNode`, `LinkPartition`, `ClogLink`, `PowerLossCrash`, `SetDiskQuota`, `InjectNextSyncEio`, and `CorruptDiskSector`. |
| **HTTP** (`wasi:http`) | Not yet | Not yet | Planned for a future release. |
| **Threads** (`wasm-threads`) | Unsupported | Unsupported | Disabled by design to preserve single-threaded determinism. |
