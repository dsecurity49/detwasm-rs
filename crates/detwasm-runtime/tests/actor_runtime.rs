#![allow(clippy::disallowed_methods)]
#![allow(clippy::disallowed_types)] // Benchmark timing in integration tests intentionally reads wall-clock Instant.
use std::path::PathBuf;
use std::time::Instant;

use detwasm_runtime::{DetEngineOptions, WasmActorNode, build_deterministic_engine};
use detwasm_sim::{ChaosConfig, SimCluster, SimNode};
use detwasm_types::{IncarnationId, NodeId, Seed64};

fn make_raft_cluster(seed: u64, bug_mode: i32, chaos: ChaosConfig) -> SimCluster<WasmActorNode> {
    let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
    let wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("guests/kv_raft.wasm");
    let raw_wasm = std::fs::read(wasm_path).expect("kv_raft.wasm missing");
    let module = WasmActorNode::compile_instrumented(&engine, &raw_wasm).unwrap();
    let s = Seed64(seed);
    let nodes = (0..3)
        .map(|i| {
            let nid = NodeId(i);
            let rng = s.derive_node_rng(nid, IncarnationId(0));
            WasmActorNode::new(
                engine.clone(),
                module.clone(),
                nid,
                IncarnationId(0),
                rng,
                16 * 1024 * 1024,
            )
            .unwrap()
        })
        .collect();
    SimCluster::new(s, nodes, chaos, bug_mode).unwrap()
}

#[test]
fn test_1_bit_for_bit_determinism_raft_3_nodes() {
    let chaos = ChaosConfig::default();
    let t0 = Instant::now();
    let mut c1 = make_raft_cluster(0xDEAD_BEEF_CAFE_BABE, 1, chaos.clone());
    let r1 = c1.run(1000, false).unwrap();
    let dt1 = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let mut c2 = make_raft_cluster(0xDEAD_BEEF_CAFE_BABE, 1, chaos);
    let r2 = c2.run(1000, false).unwrap();
    let dt2 = t1.elapsed().as_secs_f64() * 1000.0;

    println!(
        "[TEST 1] 1000 steps | fuel={} | commits={} | run1={:.2}ms run2={:.2}ms | merkle={} | trace={}",
        r1.total_fuel,
        r1.commits.len(),
        dt1,
        dt2,
        r1.cluster_merkle_root.to_hex(),
        r1.trace_hash.to_hex()
    );
    assert_eq!(r1.cluster_merkle_root, r2.cluster_merkle_root);
    assert_eq!(r1.trace_hash, r2.trace_hash);
    assert_eq!(r1.total_fuel, r2.total_fuel);
    assert_eq!(r1.commits, r2.commits);
}

#[test]
fn test_2_swarm_split_brain_discovery_and_replay() {
    let chaos = ChaosConfig::default();
    let t0 = Instant::now();
    let mut failing_seed = None;
    let mut first_report = None;
    for seed in 1..=100u64 {
        let mut c = make_raft_cluster(seed, 1, chaos.clone());
        let rep = c.run(600, true).unwrap();
        if !rep.violations.is_empty() {
            failing_seed = Some(seed);
            first_report = Some(rep);
            break;
        }
    }
    let scan_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let seed = failing_seed.expect("expected split-brain seed in 1..=100");
    let rep1 = first_report.unwrap();

    // Replay exact seed
    let t1 = Instant::now();
    let mut replay_c = make_raft_cluster(seed, 1, chaos.clone());
    let rep2 = replay_c.run(600, true).unwrap();
    let replay_ms = t1.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(rep1.cluster_merkle_root, rep2.cluster_merkle_root);
    assert_eq!(rep1.trace_hash, rep2.trace_hash);
    assert_eq!(rep1.violations, rep2.violations);

    // Verify bug_mode=0 has 0 violations on that same seed
    let mut fixed_c = make_raft_cluster(seed, 0, chaos);
    let rep_fixed = fixed_c.run(600, false).unwrap();
    assert!(rep_fixed.violations.is_empty());

    println!(
        "[TEST 2] Found split-brain on seed={} in {:.2}ms | replay={:.2}ms | fixed_violations=0 | msg={}",
        seed, scan_ms, replay_ms, rep1.violations[0].message
    );
}

#[test]
fn test_3_16mib_heap_dirty_page_mprotect_snapshot_speed() {
    // 256 Wasm pages = 16 MiB linear memory (4,096 x 4 KiB pages)
    let wat_src = r#"
        (module
          (memory (export "memory") 256)
          (global $private_sp (mut i32) (i32.const 1024))
          (func (export "touch_page") (param $off i32) (result i32)
            (i32.store (local.get $off) (i32.add (i32.load (local.get $off)) (i32.const 1)))
            (global.set $private_sp (i32.add (global.get $private_sp) (i32.const 16)))
            (global.get $private_sp)
          )
          (func (export "read_sp") (result i32)
            (global.get $private_sp)
          )
          (func (export "read_mem") (param $off i32) (result i32)
            (i32.load (local.get $off))
          )
        )
    "#;
    let wasm = wat::parse_str(wat_src).unwrap();
    let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
    let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
    let rng = Seed64(7).derive_node_rng(NodeId(0), IncarnationId(0));
    let mut node = WasmActorNode::new(
        engine,
        module,
        NodeId(0),
        IncarnationId(0),
        rng,
        32 * 1024 * 1024,
    )
    .unwrap();

    // Baseline snapshot (arms all 4,096 pages PROT_READ)
    let (snap0, _) = node.capture_snapshot().unwrap();
    assert_eq!(node.call_exported_i32("read_sp", 100_000).unwrap(), 1024);

    // Touch ONLY 1 single 4 KiB page inside the 16 MiB heap (and mutate private global `$private_sp`)
    let sp1 = node
        .call_exported_i32_arg("touch_page", 4096 * 123, 100_000)
        .unwrap();
    assert_eq!(sp1, 1040);

    // Measure O(dirty pages) mprotect snapshot on 16 MiB heap!
    let t0 = Instant::now();
    let (snap1, dirty_4k) = node.capture_snapshot().unwrap();
    let snap_ms = t0.elapsed().as_secs_f64() * 1000.0;

    // Touch another page, then restore back to snap0
    let _ = node
        .call_exported_i32_arg("touch_page", 4096 * 999, 100_000)
        .unwrap();
    assert_eq!(node.call_exported_i32("read_sp", 100_000).unwrap(), 1056);

    let t1 = Instant::now();
    let patched = node.restore_snapshot(&snap0).unwrap();
    let restore_ms = t1.elapsed().as_secs_f64() * 1000.0;

    // Verify BOTH linear memory AND private unexported `$private_sp` global restored bit-for-bit!
    assert_eq!(node.call_exported_i32("read_sp", 100_000).unwrap(), 1024);
    assert_eq!(
        node.call_exported_i32_arg("read_mem", 4096 * 123, 100_000)
            .unwrap(),
        0
    );
    assert_eq!(
        node.call_exported_i32_arg("read_mem", 4096 * 999, 100_000)
            .unwrap(),
        0
    );

    // Restore forward to snap1
    let _ = node.restore_snapshot(&snap1).unwrap();
    assert_eq!(node.call_exported_i32("read_sp", 100_000).unwrap(), 1040);
    assert_eq!(
        node.call_exported_i32_arg("read_mem", 4096 * 123, 100_000)
            .unwrap(),
        1
    );

    println!(
        "[TEST 3] 16 MiB Heap (4096 pages) | dirty_pages={} | snapshot={:.3} ms | restore={} pages in {:.3} ms | private __stack_pointer restored=OK",
        dirty_4k, snap_ms, patched, restore_ms
    );
    assert_eq!(dirty_4k, 1);
    // Keep a generous debug-build wall-clock ceiling so shared CI runners never flake
    // on scheduling jitter; `dirty_4k == 1` above proves exact dirty-page accounting.
    #[cfg(all(any(target_os = "linux", target_os = "macos"), not(debug_assertions)))]
    let max_snap_ms = 50.0;
    #[cfg(any(not(any(target_os = "linux", target_os = "macos")), debug_assertions))]
    let max_snap_ms = 250.0;
    assert!(
        snap_ms < max_snap_ms,
        "expected fast dirty-page snapshot on 16 MiB heap, got {snap_ms}ms"
    );
}

#[test]
fn test_4_memory_grow_and_shrink_on_restore() {
    let wat_src = r#"
        (module
          (memory (export "memory") 1 64)
          (func (export "grow_by") (param $n i32) (result i32)
            (memory.grow (local.get $n))
          )
          (func (export "mem_pages") (result i32)
            (memory.size)
          )
        )
    "#;
    let wasm = wat::parse_str(wat_src).unwrap();
    let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
    let module = WasmActorNode::compile_instrumented(&engine, &wasm).unwrap();
    let rng = Seed64(99).derive_node_rng(NodeId(0), IncarnationId(0));
    let mut node = WasmActorNode::new(
        engine,
        module,
        NodeId(0),
        IncarnationId(0),
        rng,
        16 * 1024 * 1024,
    )
    .unwrap();

    assert_eq!(node.call_exported_i32("mem_pages", 100_000).unwrap(), 1);
    let (snap_1page, _) = node.capture_snapshot().unwrap();

    // Grow memory from 1 page (64 KiB) -> 17 pages (1.06 MiB)
    let prev = node.call_exported_i32_arg("grow_by", 16, 100_000).unwrap();
    assert_eq!(prev, 1);
    assert_eq!(node.call_exported_i32("mem_pages", 100_000).unwrap(), 17);

    // Restore back to 1-page snapshot -> Hole #2 fix must shrink `memory.size` back to 1!
    let t0 = Instant::now();
    let _ = node.restore_snapshot(&snap_1page).unwrap();
    let shrink_ms = t0.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(node.call_exported_i32("mem_pages", 100_000).unwrap(), 1);
    assert_eq!(node.memory_byte_len(), 65536);
    println!(
        "[TEST 4] memory.grow(1 -> 17 pages) + shrink-on-restore back to 1 page in {:.3} ms: PASS",
        shrink_ms
    );
}

#[test]
fn test_5_wasm_table_mutation_and_grow_shrink_restore() {
    let wat_src = r#"
        (module
            (memory (export "memory") 1)
            (table $tbl 1 funcref)
            (elem (i32.const 0) $fn_a)
            (elem declare func $fn_b)
            (type $ret_i32 (func (result i32)))
            (func $fn_a (result i32) (i32.const 111))
            (func $fn_b (result i32) (i32.const 222))
            (func (export "dispatch") (result i32)
                (call_indirect (type $ret_i32) (i32.const 0))
            )
            (func (export "mutate_and_grow") (result i32)
                ;; Overwrite slot 0 with $fn_b and grow table from 1 -> 5 slots.
                (table.set $tbl (i32.const 0) (ref.func $fn_b))
                (drop (table.grow $tbl (ref.null func) (i32.const 4)))
                (table.size $tbl)
            )
            (func (export "table_len") (result i32)
                (table.size $tbl)
            )
        )
    "#;
    let raw = wat::parse_str(wat_src).expect("parse wat");
    let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
    let module = WasmActorNode::compile_instrumented(&engine, &raw).unwrap();
    let rng = Seed64(55).derive_node_rng(NodeId(0), IncarnationId(0));
    let mut node = WasmActorNode::new(
        engine,
        module,
        NodeId(0),
        IncarnationId(0),
        rng,
        4 * 1024 * 1024,
    )
    .unwrap();

    assert_eq!(node.call_exported_i32("dispatch", 100_000).unwrap(), 111);
    assert_eq!(node.call_exported_i32("table_len", 100_000).unwrap(), 1);
    let (snap, _) = node.capture_snapshot().unwrap();

    // Mutate slot 0 ($fn_a -> $fn_b) and grow table (1 -> 5).
    assert_eq!(
        node.call_exported_i32("mutate_and_grow", 100_000).unwrap(),
        5
    );
    assert_eq!(node.call_exported_i32("dispatch", 100_000).unwrap(), 222);

    // Restore must roll back BOTH call_indirect target (222 -> 111) AND table.size (5 -> 1)!
    node.restore_snapshot(&snap).unwrap();
    assert_eq!(node.call_exported_i32("table_len", 100_000).unwrap(), 1);
    assert_eq!(node.call_exported_i32("dispatch", 100_000).unwrap(), 111);
    println!(
        "[TEST 5] Wasm private funcref table.set + table.grow(1 -> 5) shrink-on-restore: PASS"
    );
}

#[test]
fn test_6_parallel_swarm_determinism_and_ddmin_shrinker_e2e() {
    use detwasm_sim::FaultTapeMode;
    use detwasm_verify::{ShrinkConfig, SwarmConfig, run_swarm, shrink_fault_tape};

    let chaos = ChaosConfig::default();
    let cfg_1 = SwarmConfig {
        base_seed: 80,
        total_seeds: 100,
        workers: 1,
        max_steps_per_seed: 600,
        stop_on_first: true,
        required_sometimes: vec!["commit_recorded".into(), "partition_injected".into()],
    };
    let cfg_4 = SwarmConfig {
        workers: 4,
        ..cfg_1.clone()
    };

    let r1 = run_swarm(&cfg_1, |seed| {
        Ok(make_raft_cluster(seed.0, 1, chaos.clone()))
    })
    .unwrap();
    let r4 = run_swarm(&cfg_4, |seed| {
        Ok(make_raft_cluster(seed.0, 1, chaos.clone()))
    })
    .unwrap();

    assert_eq!(r1.failures.len(), 1);
    assert_eq!(r4.failures.len(), 1);
    assert_eq!(
        r1.failures[0].seed, r4.failures[0].seed,
        "stop_on_first must deterministically select the exact same lowest failing seed across 1 vs 4 workers"
    );

    let fail = &r4.failures[0];
    let engine = build_deterministic_engine(&DetEngineOptions::default()).unwrap();
    let wasm_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("guests/kv_raft.wasm");
    let raw_wasm = std::fs::read(&wasm_path).unwrap();
    let module = WasmActorNode::compile_instrumented(&engine, &raw_wasm).unwrap();

    let shrunk = shrink_fault_tape(
        |mode| {
            let nodes = (0..3)
                .map(|i| {
                    let nid = NodeId(i);
                    let rng = fail.seed.derive_node_rng(nid, IncarnationId(0));
                    WasmActorNode::new(
                        engine.clone(),
                        module.clone(),
                        nid,
                        IncarnationId(0),
                        rng,
                        16 * 1024 * 1024,
                    )
                    .unwrap()
                })
                .collect();
            SimCluster::with_fault_mode(fail.seed, nodes, chaos.clone(), 1, mode)
        },
        &fail.recorded_faults,
        &fail.violation.kind,
        600,
        &ShrinkConfig {
            snap_interval: 1,
            ..ShrinkConfig::default()
        },
    )
    .unwrap();

    println!(
        "[TEST 6] Parallel swarm (1 vs 4 workers) deterministic seed={} | shrink {} -> {} faults | skipped_steps={}",
        fail.seed.0,
        shrunk.original_faults,
        shrunk.minimal_faults.len(),
        shrunk.steps_skipped_via_snap
    );
    assert!(shrunk.minimal_faults.len() < shrunk.original_faults);
    assert!(shrunk.steps_skipped_via_snap > 0);

    // Replay the minimal shrunk tape and prove it still triggers the exact violation.
    let nodes = (0..3)
        .map(|i| {
            let nid = NodeId(i);
            let rng = fail.seed.derive_node_rng(nid, IncarnationId(0));
            WasmActorNode::new(
                engine.clone(),
                module.clone(),
                nid,
                IncarnationId(0),
                rng,
                16 * 1024 * 1024,
            )
            .unwrap()
        })
        .collect();
    let mut replay_cluster = SimCluster::with_fault_mode(
        fail.seed,
        nodes,
        chaos,
        1,
        FaultTapeMode::Replay(shrunk.minimal_faults),
    )
    .unwrap();
    let rep = replay_cluster.run(600, true).unwrap();
    assert!(!rep.violations.is_empty());
    assert_eq!(rep.violations[0].kind, fail.violation.kind);
}

#[test]
fn test_7_sansio_rust_state_machine_cow_swarm_and_ddmin_shrink() {
    use detwasm_sim::FaultTapeMode;
    use detwasm_verify::{ShrinkConfig, SwarmConfig, run_swarm, shrink_fault_tape};

    let make_cluster_with_mode = |wasm_bytes: &[u8],
                                  seed: Seed64,
                                  num_nodes: u32,
                                  bug_mode: i32,
                                  chaos: ChaosConfig,
                                  mode: FaultTapeMode| {
        let engine = build_deterministic_engine(&DetEngineOptions::default())?;
        let module = WasmActorNode::compile_instrumented(&engine, wasm_bytes)?;
        let mut nodes = Vec::with_capacity(num_nodes as usize);
        for i in 0..num_nodes {
            let nid = NodeId(i);
            let rng = seed.derive_node_rng(nid, IncarnationId(0));
            nodes.push(WasmActorNode::new(
                engine.clone(),
                module.clone(),
                nid,
                IncarnationId(0),
                rng,
                16 * 1024 * 1024,
            )?);
        }
        SimCluster::with_fault_mode(seed, nodes, chaos, bug_mode, mode)
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let manifest = root.join("guests/sansio_kv_core/Cargo.toml");
    let guest_target_dir = root.join("target/guest_builds/sansio_kv_core");
    let status = std::process::Command::new("cargo")
        .env_remove("CARGO_TARGET_DIR")
        .args([
            "build",
            "--locked",
            "--manifest-path",
            manifest.to_str().unwrap(),
            "--target",
            "wasm32-unknown-unknown",
            "--target-dir",
            guest_target_dir.to_str().unwrap(),
            "--release",
        ])
        .status()
        .expect("build sansio_kv_core");
    assert!(status.success(), "cargo build sansio_kv_core failed");

    let wasm_path = guest_target_dir.join("wasm32-unknown-unknown/release/sansio_kv_core.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("read sansio_kv_core.wasm");

    let chaos = ChaosConfig::default();
    let cfg = SwarmConfig {
        base_seed: 1,
        total_seeds: 30,
        workers: 2,
        max_steps_per_seed: 600,
        stop_on_first: true,
        required_sometimes: vec![],
    };

    let swarm_rep = run_swarm(&cfg, |seed| {
        make_cluster_with_mode(
            &wasm_bytes,
            seed,
            3,
            1,
            chaos.clone(),
            FaultTapeMode::Record,
        )
    })
    .expect("run sansio swarm");
    assert!(
        !swarm_rep.failures.is_empty(),
        "expected sansio buggy guest (bug_mode=1) to trigger STALE_LEADER_SPLIT_BRAIN"
    );
    let fail = &swarm_rep.failures[0];
    assert!(
        matches!(
            fail.violation.kind.as_str(),
            "STALE_LEADER_SPLIT_BRAIN" | "SAME_TERM_SPLIT_BRAIN"
        ),
        "unexpected violation: {}",
        fail.violation.kind
    );

    let shrink_res = shrink_fault_tape(
        |mode| make_cluster_with_mode(&wasm_bytes, fail.seed, 3, 1, chaos.clone(), mode),
        &fail.recorded_faults,
        &fail.violation.kind,
        600,
        &ShrinkConfig {
            snap_interval: 64,
            max_evals: 200,
            step_slack: 64,
        },
    )
    .expect("shrink sansio fault tape");

    println!(
        "[TEST 7 - SANS-IO RUST CORE] seed={} shrunk {} -> {} faults (snapshots_cached={}, steps_skipped={})",
        fail.seed.0,
        shrink_res.original_faults,
        shrink_res.minimal_faults.len(),
        shrink_res.snapshots_cached,
        shrink_res.steps_skipped_via_snap
    );
    assert!(shrink_res.minimal_faults.len() <= shrink_res.original_faults);
    assert!(shrink_res.snapshots_cached > 0);

    // Fixed mode (bug_mode=0) passes cleanly across 10 seeds with zero split-brain violations.
    let fixed_cfg = SwarmConfig {
        base_seed: 1,
        total_seeds: 10,
        workers: 2,
        max_steps_per_seed: 400,
        stop_on_first: true,
        required_sometimes: vec![],
    };
    let fixed_rep = run_swarm(&fixed_cfg, |seed| {
        make_cluster_with_mode(
            &wasm_bytes,
            seed,
            3,
            0,
            chaos.clone(),
            FaultTapeMode::Record,
        )
    })
    .expect("run sansio fixed swarm");
    assert!(
        fixed_rep.failures.is_empty(),
        "unexpected violation in fixed sansio guest: {:?}",
        fixed_rep.failures
    );
}
