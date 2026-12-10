# DetWasm Examples

Four self-contained runnable examples demonstrating `detwasm-rs` deterministic simulation testing features:

1. **Lease-Expiry Split-Brain Under Clock Drift** (`crates/detwasm-runtime/examples/clock_drift_lease_split_brain.rs`)
   - Demonstrates per-node `clock_offset_ns` and `clock_drift_ppm` catching a deterministic leader-lease overlap between a slow-drifting lease holder (`-200_000` ppm) and a fast-drifting challenger (`+200_000` ppm).
   - Run:
     ```bash
     cargo run --locked -p detwasm-runtime --example clock_drift_lease_split_brain
     ```

2. **WAL / SSTable `link_at` + `fsync` Power-Loss Corruption** (`crates/detwasm-runtime/examples/wal_sstable_link_crash.rs`)
   - Demonstrates `DetVfs::link_at` hard links and ALICE-style parent-directory `sync_dir` crash consistency, catching an un-synced hard-link drop on power loss and verifying the `sync_dir` fix deterministically.
   - Run:
     ```bash
     cargo run --locked -p detwasm-runtime --example wal_sstable_link_crash
     ```

### 3. Pathfinder Double-Crash & Protocol-Honest TCP/UDP Chaos (`wal_double_crash_pathfinder`)
```bash
cargo run -p detwasm-runtime --example wal_double_crash_pathfinder
```
Enumerates deduplicated post-crash `DetVfs` images via `enumerate_crash_images`, catches a non-atomic WAL recovery bug on a **second crash during recovery** (which passes single-crash testing), verifies the atomic `tmp -> sync_file -> rename -> sync_dir` fix, and exercises fail-slow `DiskLatencyModel` spikes plus 3-byte TCP short-read chunking with zero reordering.

### 4. Guided Swarm, ProbDD vs ddmin, and 4 KiB CoW Restore Benchmark (`guided_swarm_benchmark`)
```bash
cargo run -p detwasm-runtime --example guided_swarm_benchmark
```
Benchmarks `run_guided_swarm` (VOPR `SwarmProfile` + numeric guidance + champion trace-prefix branching) against unguided `run_swarm`, compares `ProbDd` (ESEC/FSE '21) against classic `ddmin`, and measures 4 KiB CoW `TrackedRegion` snapshot/restore latency.
