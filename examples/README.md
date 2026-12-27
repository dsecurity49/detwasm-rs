# Examples

Five runnable examples showing how `detwasm-rs` catches real distributed-systems and storage bugs deterministically.

## 1. Leader Lease Split-Brain Under Clock Drift

**File:** `crates/detwasm-runtime/examples/clock_drift_lease_split_brain.rs`

Runs two nodes whose virtual clocks drift in opposite directions (`-200,000` ppm vs `+200,000` ppm) and shows how a lease-based leader election can overlap and create split-brain.

```sh
cargo run --locked -p detwasm-runtime --example clock_drift_lease_split_brain
```

## 2. Missing Parent Directory `fsync` on Hard-Link Crash

**File:** `crates/detwasm-runtime/examples/wal_sstable_link_crash.rs`

Creates a hard link for a WAL/SSTable file without syncing the parent directory, triggers a simulated power loss to show the entry disappearing, and then verifies that calling `sync_dir` fixes the bug.

```sh
cargo run --locked -p detwasm-runtime --example wal_sstable_link_crash
```

## 3. Crash-During-Recovery (Double Crash) & Network Chaos

**File:** `crates/detwasm-runtime/examples/wal_double_crash_pathfinder.rs`

Enumerates possible post-crash disk images and injects a **second crash while WAL recovery is running** (a bug that single-crash tests miss). It then verifies the atomic temp-file + sync + rename fix, while also exercising slow disk spikes and short TCP reads.

```sh
cargo run --locked -p detwasm-runtime --example wal_double_crash_pathfinder
```

## 4. Guided Swarm, Shrinking, and Snapshot Speed Benchmark

**File:** `crates/detwasm-runtime/examples/guided_swarm_benchmark.rs`

Compares guided seed exploration against plain unguided swarm search, compares probabilistic fault shrinking (`ProbDD`) against classic binary-splitting (`ddmin`), and benchmarks 4 KiB snapshot and restore speed on a 4 MiB linear memory.

```sh
cargo run --locked -p detwasm-runtime --example guided_swarm_benchmark
```

## 5. Grey Failures, Lying `fsync`, and Multi-Target OSS Harnesses

**File:** `crates/detwasm-runtime/examples/v04_oss_targets_showcase.rs`

Runs deterministic self-contained simulations inspired by real-world storage and consensus failure modes.

Demonstrates an OpenRaft-style 3-node cluster under rolling link clogs, slow-loris 1-byte TCP reads, Pareto tail latency, recovery liveness, and linearizability checks; tests a Turso/Limbo-style WAL under `ext4` zero-filled appends and lying `fsync`; and validates the TinyGo WASI 0.2 example (`guests/tinygo_wasip2_kv/`).

```sh
cargo run --locked -p detwasm-runtime --example v04_oss_targets_showcase
```
