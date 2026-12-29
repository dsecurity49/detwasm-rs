#![allow(clippy::disallowed_types, clippy::disallowed_methods)] // Wall-clock benchmark binary intentionally uses Instant.
//! Landmark v0.3.0 Benchmark: Guided Swarm (`always_lt!` + Champion Prefix Branching) vs
//! Unguided Swarm, `ProbDd` (ESEC/FSE '21) vs `Ddmin` Shrinking, and 4 KiB CoW Restore Latency.

#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
use std::time::Instant;

use detwasm_sim::{
    ChaosConfig, FaultOp, FaultTapeMode, GuidanceHit, HostOutbox, NetMessage, ScheduledFault,
    SimCluster, SimNode,
};
use detwasm_snap::{NodeSnapshot, PageTree, SNAP_PAGE_SIZE, TrackedRegion};
use detwasm_types::{DetError, DetRng, IncarnationId, NodeId, Seed64, SimTimeNs, StepOutcome};
use detwasm_verify::{
    GuidedSwarmConfig, ShrinkAlgorithm, ShrinkConfig, SwarmConfig, run_guided_swarm, run_swarm,
    shrink_fault_tape_with_algorithm,
};

/// Multi-stage stateful protocol actor that only trips a safety invariant after progressing
/// through 4 consecutive guarded milestones, emitting Antithesis-style numeric guidance.
#[derive(Clone)]
struct StagedActor {
    id: NodeId,
    incarnation: IncarnationId,
    rng: DetRng,
    stage: u32,
    bug_mode: i32,
}

impl SimNode for StagedActor {
    fn node_id(&self) -> NodeId {
        self.id
    }
    fn incarnation(&self) -> IncarnationId {
        self.incarnation
    }
    fn is_quiescent(&self) -> bool {
        true
    }
    fn call_init(&mut self, _num_nodes: u32, bug_mode: i32) -> Result<StepOutcome, DetError> {
        self.bug_mode = bug_mode;
        Ok(StepOutcome::Completed { consumed_fuel: 1 })
    }
    fn call_tick(
        &mut self,
        _now: SimTimeNs,
        _fuel_budget: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError> {
        let mut out = HostOutbox::default();
        if self.bug_mode == 2 {
            // Fault-dependent mode: only fails when THIS node crashed (incarnation >= 1) AND
            // received a peer heartbeat from a crashed peer (stage == 99).
            if self.incarnation.0 >= 1 {
                let peer = NodeId(1 - self.id.0);
                out.sent_msgs.push(NetMessage {
                    src: self.id,
                    dst: peer,
                    msg_type: 77,
                    term: 1,
                    key: 0,
                    val: self.incarnation.0 as i32,
                });
            }
            if self.incarnation.0 >= 1 && self.stage == 99 {
                out.always_violations
                    .push("DUAL_CRASH_RECOVERY_BUG".to_string());
            }
            return Ok((StepOutcome::Completed { consumed_fuel: 1 }, out));
        }
        // Progress to the next stage only on a rare roll; numeric guidance tracks distance to breach.
        if self.rng.next_u32().is_multiple_of(8) {
            self.stage = self.stage.saturating_add(1);
        }
        out.guidance_hits.push(GuidanceHit::Numeric {
            id: "stage_limit".to_string(),
            left: i64::from(self.stage),
            right: 4,
            maximize: true,
        });
        if self.stage >= 4 {
            out.always_violations.push("stage_limit".to_string());
        }
        Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
    }
    fn call_msg(
        &mut self,
        _now: SimTimeNs,
        msg: &NetMessage,
        _fuel_budget: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError> {
        if self.bug_mode == 2 && msg.msg_type == 77 && msg.val >= 1 {
            self.stage = 99;
        }
        Ok((
            StepOutcome::Completed { consumed_fuel: 1 },
            HostOutbox::default(),
        ))
    }
    fn call_client_write(
        &mut self,
        _now: SimTimeNs,
        _key: i32,
        _val: i32,
        _fuel_budget: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError> {
        Ok((
            StepOutcome::Completed { consumed_fuel: 1 },
            HostOutbox::default(),
        ))
    }
    fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
        let mut arr = [0u8; SNAP_PAGE_SIZE];
        arr[..4].copy_from_slice(&self.stage.to_le_bytes());
        let tree = PageTree::empty(SNAP_PAGE_SIZE)
            .apply_dirty_batch(SNAP_PAGE_SIZE, &[(0, Some(std::sync::Arc::new(arr)))]);
        let globals = std::sync::Arc::new(std::collections::BTreeMap::new());
        let tables = std::sync::Arc::new(std::collections::BTreeMap::new());
        let rng = self.rng.snapshot();
        let state_hash =
            NodeSnapshot::compute_hash(self.id, self.incarnation, &tree, &globals, &tables, &rng);
        Ok((
            NodeSnapshot {
                node_id: self.id,
                incarnation: self.incarnation,
                memory: tree,
                globals,
                tables,
                rng,
                fault_rng: None,
                state_hash,
            },
            1,
        ))
    }
    fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
        self.incarnation = snap.incarnation;
        self.rng = DetRng::restore(&snap.rng);
        self.stage = match snap.memory.get_page(0) {
            Some(p0) => u32::from_le_bytes([p0[0], p0[1], p0[2], p0[3]]),
            None => 0,
        };
        Ok(1)
    }
    fn simulate_crash_and_restart(
        &mut self,
        new_incarnation: IncarnationId,
        new_rng: DetRng,
    ) -> Result<(), DetError> {
        self.incarnation = new_incarnation;
        self.rng = new_rng;
        self.stage = 0;
        Ok(())
    }
}

fn make_staged_cluster(
    seed: Seed64,
    chaos: ChaosConfig,
    bug_mode: i32,
    mode: FaultTapeMode,
) -> Result<SimCluster<StagedActor>, DetError> {
    let nodes = (0..2)
        .map(|i| StagedActor {
            id: NodeId(i),
            incarnation: IncarnationId(0),
            rng: seed.derive_node_rng(NodeId(i), IncarnationId(0)),
            stage: 0,
            bug_mode,
        })
        .collect();
    SimCluster::with_fault_mode(seed, nodes, chaos, bug_mode, mode)
}

fn main() {
    let chaos = ChaosConfig::default();

    // 1. Guided Swarm vs Unguided Swarm
    let t0 = Instant::now();
    let unguided = run_swarm(
        &SwarmConfig {
            base_seed: 1,
            total_seeds: 32,
            workers: 2,
            max_steps_per_seed: 120,
            stop_on_first: false,
            required_sometimes: Vec::new(),
        },
        |seed| make_staged_cluster(seed, chaos.clone(), 1, FaultTapeMode::Record),
    )
    .unwrap();
    let unguided_ms = t0.elapsed().as_secs_f64() * 1000.0;

    let t1 = Instant::now();
    let guided = run_guided_swarm(
        &GuidedSwarmConfig {
            base_seed: 1,
            total_runs: 32,
            batch_size: 8,
            workers: 2,
            max_steps_per_run: 120,
            champions_per_assertion: 2,
            stop_on_first: false,
            required_sometimes: Vec::new(),
            bitstate_bytes: detwasm_verify::DEFAULT_SWARM_BITSTATE_BYTES,
        },
        &chaos,
        |seed, c| make_staged_cluster(seed, c, 1, FaultTapeMode::Record),
    )
    .unwrap();
    let guided_ms = t1.elapsed().as_secs_f64() * 1000.0;

    println!(
        "1. Guided Swarm vs Unguided (32 runs): unguided={} failures ({:.1}ms) | guided={} failures, {} prefix branches, {} champions ({:.1}ms)",
        unguided.failures.len(),
        unguided_ms,
        guided.failures.len(),
        guided.prefix_branches_executed,
        guided.champions.len(),
        guided_ms
    );

    // 2. ProbDD (ESEC/FSE '21) vs classic ddmin on a real 2-of-32 fault-dependent bug
    let mut noisy_tape: Vec<ScheduledFault> = Vec::with_capacity(32);
    for i in 0..32u64 {
        let op = match i {
            7 => FaultOp::CrashNode {
                restart_delay_ms: 5,
            },
            21 => FaultOp::CrashNode {
                restart_delay_ms: 5,
            },
            _ => FaultOp::PartitionNode { isolated: false },
        };
        let target = if i == 7 {
            NodeId(0)
        } else if i == 21 {
            NodeId(1)
        } else {
            NodeId((i % 2) as u32)
        };
        noisy_tape.push(ScheduledFault {
            trigger_step: i + 2,
            deliver_at: SimTimeNs((i + 2) * 5_000_000),
            target,
            op,
        });
    }
    let clean_chaos = ChaosConfig {
        drop_prob_ppm: 0,
        partition_prob_ppm: 0,
        crash_prob_ppm: 0,
        ..ChaosConfig::default()
    };
    let shrink_cfg = ShrinkConfig {
        snap_interval: 16,
        max_evals: 200,
        step_slack: 64,
    };
    let probdd_res = shrink_fault_tape_with_algorithm(
        |mode| make_staged_cluster(Seed64(7), clean_chaos.clone(), 2, mode),
        &noisy_tape,
        "ALWAYS_VIOLATION:DUAL_CRASH_RECOVERY_BUG",
        200,
        &shrink_cfg,
        ShrinkAlgorithm::ProbDd,
    )
    .unwrap();
    let ddmin_res = shrink_fault_tape_with_algorithm(
        |mode| make_staged_cluster(Seed64(7), clean_chaos.clone(), 2, mode),
        &noisy_tape,
        "ALWAYS_VIOLATION:DUAL_CRASH_RECOVERY_BUG",
        200,
        &shrink_cfg,
        ShrinkAlgorithm::Ddmin,
    )
    .unwrap();

    println!(
        "2. Shrinker Benchmark ({} faults -> 2 critical): ProbDD -> {} faults in {} evals | ddmin -> {} faults in {} evals",
        noisy_tape.len(),
        probdd_res.minimal_faults.len(),
        probdd_res.evals,
        ddmin_res.minimal_faults.len(),
        ddmin_res.evals
    );
    assert_eq!(probdd_res.minimal_faults.len(), 2);
    assert_eq!(ddmin_res.minimal_faults.len(), 2);

    // 3. 4 KiB CoW TrackedRegion Snapshot/Restore Benchmark (4 MiB linear memory, 2 dirty pages)
    let mem_bytes = 4 * 1024 * 1024;
    let region = TrackedRegion::new(mem_bytes, mem_bytes, 0).unwrap();
    let base_tree = PageTree::empty(mem_bytes);
    let (snap0, _) = unsafe { region.snapshot_into_tree(&base_tree) }.unwrap();

    let iters = 200u32;
    let t2 = Instant::now();
    for i in 0..iters {
        region.mark_range_writable(0, SNAP_PAGE_SIZE).unwrap();
        region
            .mark_range_writable(1024 * 1024, SNAP_PAGE_SIZE)
            .unwrap();
        unsafe {
            *region.base_ptr() = (i & 0xFF) as u8;
            *region.base_ptr().add(1024 * 1024) = ((i + 1) & 0xFF) as u8;
        }
        let (snap_i, _) = unsafe { region.snapshot_into_tree(&snap0) }.unwrap();
        unsafe { region.restore_in_place(&snap_i, &snap0) }.unwrap();
    }
    let avg_us = (t2.elapsed().as_secs_f64() * 1_000_000.0) / f64::from(iters);
    println!(
        "3. 4 KiB CoW Snapshot+Restore (4 MiB RAM, 2 dirty pages, backend={}): avg {:.1} us/cycle",
        detwasm_snap::snapshot_backend_name(),
        avg_us
    );
}
