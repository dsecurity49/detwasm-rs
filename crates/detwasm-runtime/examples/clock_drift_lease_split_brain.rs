//! Example 1: Lease-expiry split-brain under per-node clock drift.
//!
//! Demonstrates how DetWasm's per-node `clock_offset_ns` and `clock_drift_ppm` expose
//! time-based leader-lease split-brain deterministically without changing guest logic.
//!
//! Run with:
//! ```bash
//! cargo run --locked -p detwasm-runtime --example clock_drift_lease_split_brain
//! ```

use detwasm_runtime::vfs::DetVfs;
use detwasm_runtime::wasi_core::DetWasiConfig;
use detwasm_runtime::wasi_p1::run_wasip1_bytes;
use detwasm_types::{NodeId, Seed64, SimTimeNs};

/// Minimal WASI Preview 1 guest that reads its local monotonic clock at startup,
/// sleeps for `lease_ms` on its local monotonic clock, and emits `(start_local_ns, end_local_ns)`
/// as two little-endian `u64` values on stdout.
fn lease_holder_wasm(sleep_ns: u64) -> Vec<u8> {
    let wat = format!(
        r#"
        (module
          (import "wasi_snapshot_preview1" "clock_time_get" (func $clock (param i32 i64 i32) (result i32)))
          (import "wasi_snapshot_preview1" "poll_oneoff" (func $poll (param i32 i32 i32 i32) (result i32)))
          (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
          (memory (export "memory") 1)
          (func (export "_start")
            ;; Record start monotonic time at mem[0..8]
            (drop (call $clock (i32.const 1) (i64.const 0) (i32.const 0)))
            ;; Relative sleep for {sleep_ns} ns on local monotonic clock (clock_id=1)
            (i32.store (i32.const 144) (i32.const 1))
            (i64.store (i32.const 152) (i64.const {sleep_ns}))
            (drop (call $poll (i32.const 128) (i32.const 256) (i32.const 1) (i32.const 300)))
            ;; Record end monotonic time at mem[8..16]
            (drop (call $clock (i32.const 1) (i64.const 0) (i32.const 8)))
            ;; Write both 8-byte timestamps to stdout
            (i32.store (i32.const 32) (i32.const 0))
            (i32.store (i32.const 36) (i32.const 16))
            (drop (call $write (i32.const 1) (i32.const 32) (i32.const 1) (i32.const 48)))
          )
        )
        "#
    );
    wat::parse_str(&wat).expect("valid WAT lease holder")
}

fn run_scenario(
    label: &str,
    node0_drift_ppm: i32,
    node1_drift_ppm: i32,
    node1_offset_ns: i64,
) -> (u64, u64, bool) {
    // Node 0 holds a 100ms lease starting at t=1000ms.
    // Node 1 waits 105ms (5ms safety margin) before claiming the lease.
    let lease_wasm = lease_holder_wasm(100_000_000);
    let challenger_wasm = lease_holder_wasm(105_000_000);

    let mut vfs0 = DetVfs::new();
    let cfg0 = DetWasiConfig {
        seed: Seed64(42),
        node_id: NodeId(0),
        start_time: SimTimeNs(1_000_000_000),
        clock_drift_ppm: node0_drift_ppm,
        ..DetWasiConfig::default()
    };
    let out0 = run_wasip1_bytes(&lease_wasm, cfg0, &mut vfs0).expect("run node 0");

    let mut vfs1 = DetVfs::new();
    let cfg1 = DetWasiConfig {
        seed: Seed64(42),
        node_id: NodeId(1),
        start_time: SimTimeNs(1_000_000_000),
        clock_offset_ns: node1_offset_ns,
        clock_drift_ppm: node1_drift_ppm,
        ..DetWasiConfig::default()
    };
    let out1 = run_wasip1_bytes(&challenger_wasm, cfg1, &mut vfs1).expect("run node 1");

    // Compare cluster-global real virtual timestamps when Node 0 releases vs Node 1 acquires.
    let node0_release_global_ns = out0.final_time.0;
    let node1_acquire_global_ns = out1.final_time.0;
    let split_brain = node1_acquire_global_ns < node0_release_global_ns;

    println!(
        "[{label}] node0_release={}ms node1_acquire={}ms split_brain={}",
        node0_release_global_ns / 1_000_000,
        node1_acquire_global_ns / 1_000_000,
        split_brain
    );
    (
        node0_release_global_ns,
        node1_acquire_global_ns,
        split_brain,
    )
}

fn main() {
    // 1. Synchronized clocks: Node 0 releases at 1100ms, Node 1 acquires at 1105ms -> SAFE.
    let (_, _, split_sync) = run_scenario("zero-drift", 0, 0, 0);
    assert!(
        !split_sync,
        "synchronized clocks must preserve lease mutual exclusion"
    );

    // 2. Drifted clocks: Node 0 runs 20% slow (-200_000 ppm), Node 1 runs 20% fast (+200_000 ppm).
    // Node 1 believes 105ms elapsed and acquires leadership while Node 0 still holds its lease!
    let (r1, a1, split_drift_1) = run_scenario("clock-drift", -200_000, 200_000, 0);
    let (r2, a2, split_drift_2) = run_scenario("clock-drift-replay", -200_000, 200_000, 0);
    assert!(
        split_drift_1,
        "expected deterministic lease split-brain under clock drift"
    );
    assert_eq!(
        (r1, a1, split_drift_1),
        (r2, a2, split_drift_2),
        "split-brain reproduction must be bit-for-bit deterministic"
    );

    println!(
        "PASS: caught deterministic {}ms split-brain overlap under clock drift!",
        (r1 - a1) / 1_000_000
    );
}
