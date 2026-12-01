# DetWasm Examples

Two self-contained runnable examples demonstrating `detwasm-rs` deterministic simulation testing features:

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
