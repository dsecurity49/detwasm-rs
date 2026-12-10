# DetWasm Compatibility Matrix

Support status and determinism guarantees for `detwasm-rs` `0.3.0`.

## Determinism Tiers

| Tier | Status | Details |
| :--- | :--- | :--- |
| **Repeatability** | Verified | Identical `(Seed64, wasm, workload, faults)` yields bit-identical memory, VFS, socket, and trace hashes. |
| **Portable Replay** | Verified | `.detrepro` verifies guest BLAKE3 digest; shrunk cluster manifests resolve paths from any directory. |
| **Cross-Platform** | Verified in CI | Canonical 4 KiB `PageTree`, NaN canonicalization, and `ubuntu-latest`, `macos-latest`, and `windows-latest` CI (Unix `mprotect` CoW + portable Windows 4 KiB chunk-diff backend). |

## WASI 0.1 / 0.2.12 / 0.3.0 Matrix

- **WASI Preview 1 (`detwasm wasip1`, `wasi_p1.rs`)**: Pure-Rust `wasi_snapshot_preview1` core module host for Go (`GOOS=wasip1`), Zig, C/C++ (`wasi-sdk`), TinyGo, and Rust (`wasm32-wasip1`) backed by `SimTimeNs`, `DetRng`, and `DetVfs`.

### WASI 0.2.12 & WASI 0.3.0 Parity

Both adapters share `wasi_core`, `DetVfs`, and `DetSocketHub` with zero `tokio` in the host.

| Interface | WASI 0.2 | WASI 0.3 | Notes |
| :--- | :--- | :--- | :--- |
| **Clocks** (`monotonic`, `wall`/`system`, `timezone`) | Supported | Supported | Driven by `SimTimeNs`; fixed UTC epoch `1_700_000_000`; per-node skew (`clock_offset_ns`) & drift (`clock_drift_ppm`). |
| **Random** (`random`, `insecure`, `insecure-seed`) | Supported | Supported | Domain-separated `ChaCha8` (`DetRng`). |
| **CLI & Stdio** (`args`, `env`, `exit`, `stdio`) | Supported | Supported | Captured buffers, cwd `"/"`, non-TTY terminals. |
| **Filesystem** (`preopens`, `types`, `stat`, `set_times`) | Supported | Supported | Permissions, 512 B torn writes, `ENOSPC`, `EIO`, timestamps, fail-slow `DiskLatencyModel`, and Pathfinder `enumerate_crash_images` (double-crash). |
| **Symlinks** (`symlink_at`, `readlink_at`, `SYMLINK_FOLLOW`) | Supported | Supported | Loop detection (`ELOOP`); differential-tested vs Linux. |
| **Hard Links** (`link_at`) | Supported | Supported | Shared inodes, `nlink`, quota, and ALICE parent-dir `fsync` crash semantics (also WASI 0.1 `path_link`). |
| **TCP & UDP** (IPv4 + IPv6, DNS, socket options) | Supported | Supported | Wildcard bind, backpressure, latency, partitions, per-socket options, UDP drop/dup, and protocol-honest TCP jitter/clogging/short-reads/RST. |
| **Fault Injection** (cluster manifests & harness) | Supported | Supported | `PartitionNode`, `LinkPartition`, `ClogLink`, `PowerLossCrash`, `SetDiskQuota`, `InjectNextSyncEio`, `CorruptDiskSector`. |
