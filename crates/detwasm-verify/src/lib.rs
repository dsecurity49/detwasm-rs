#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Multi-core deterministic swarm fuzzing, snapshot-accelerated fault shrinking,
//! `.dettrace` binary ledger tooling, and formal verification oracles.
//!
//! Key components:
//! - [`swarm`]: Parallel seed exploration (`run_swarm`) and guided prefix branching (`run_guided_swarm`).
//! - [`shrink`]: CoW checkpoint-accelerated fault-tape shrinking (`ProbDD` and `ddmin`).
//! - [`ReproArtifact`]: Portable JSON `.detrepro` bundle pinned to the exact guest Wasm
//!   BLAKE3 digest.
//! - [`oracle`]: Linearizability, isolation, and bounded virtual-time liveness oracles.
//! - [`multiverse`]: Counterfactual causal blame analysis and explicit-state model checking.
//! - [`trace`], [`perfetto`], [`report`]: Binary traces, Perfetto export, and HTML audit reports.

/// Counterfactual causal blame analysis and explicit-state snapshot-tree exploration.
pub mod multiverse;
/// Linearizability, isolation, and bounded virtual-time liveness oracles.
pub mod oracle;
/// Native Perfetto `.pftrace` (protobuf + zstd) trace exporter.
pub mod perfetto;
/// Self-contained interactive HTML + SVG deterministic audit report generator.
pub mod report;
/// Snapshot-accelerated fault-tape shrinking (`ProbDD` and `ddmin`).
pub mod shrink;
/// Multi-core deterministic swarm search and guided exploration.
pub mod swarm;
/// Binary `.dettrace` ledger I/O, trace diffing, JSON export, and zstd sidecars.
pub mod trace;

use std::fs::File;
use std::path::Path;

use detwasm_sim::{ChaosConfig, InvariantViolation, ScheduledFault};
use detwasm_types::{DetError, PageHash, Seed64};
use serde::{Deserialize, Serialize};

pub use detwasm_sim::{AssertionEntry, AssertionMatrix, AssertionStatus};
pub use multiverse::{DEFAULT_MAX_LIVE_SNAPSHOTS, DEFAULT_MAX_VISITED_STATES};
pub use shrink::{
    FailureSignature, ShrinkAlgorithm, ShrinkConfig, ShrinkResult, compute_adaptive_probdd_priors,
    extract_causal_cone, shrink_fault_tape, shrink_fault_tape_with_algorithm,
    shrink_fault_tape_with_branches, shrink_fault_tape_with_causal_cone,
};
pub use swarm::{
    ChampionRecipe, DEFAULT_SWARM_BITSTATE_BYTES, EntropicCorpus, GuidedSwarmConfig,
    GuidedSwarmReport, SwarmConfig, SwarmFailure, SwarmReport, run_guided_swarm, run_swarm,
};

/// Single deterministic trace-prefix branch step (`fork_branch`) recorded during guided swarm exploration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchStep {
    /// Discrete cluster step at which [`detwasm_sim::SimCluster::fork_branch`] is applied.
    pub at_step: u64,
    /// Fresh deterministic RNG seed injected at this branch point.
    pub branch_seed: Seed64,
    /// Chaos regime applied from `at_step` onward.
    pub chaos: ChaosConfig,
}

/// Current schema version written to `.detrepro` artifacts.
pub const REPRO_SCHEMA_VERSION: u32 = 2;

fn default_repro_schema_v1() -> u32 {
    1
}

/// Portable `.detrepro` artifact for reproducing or shrinking a failing seed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproArtifact {
    /// Artifact schema version (`1` for legacy v0.3 files, `2` for v0.4+).
    #[serde(default = "default_repro_schema_v1")]
    pub schema_version: u32,
    /// Original path to the guest Wasm binary.
    pub wasm_path: String,
    /// Hex-encoded BLAKE3 digest of the exact guest Wasm binary.
    pub wasm_blake3: String,
    /// Failing root simulation seed.
    pub seed: Seed64,
    /// Cluster node count.
    pub num_nodes: u32,
    /// Guest bug-injection mode flag.
    pub bug_mode: i32,
    /// Step horizon used when the failure occurred.
    pub max_steps: u64,
    /// Chaos configuration active during the failing run.
    pub chaos: ChaosConfig,
    /// Recorded (or shrunk) deterministic fault tape.
    pub fault_tape: Vec<ScheduledFault>,
    /// Number of faults originally recorded before shrinking.
    pub original_fault_count: usize,
    /// First safety violation observed on this seed.
    pub violation: InvariantViolation,
    /// Hex-encoded cluster Merkle root at failure.
    pub merkle_root: String,
    /// Optional multi-stage guided-swarm prefix branch chain required to replay branched failures.
    #[serde(default)]
    pub branch_chain: Vec<BranchStep>,
    /// `true` when reproducing this fault tape requires [`detwasm_sim::FaultTapeMode::ReplayAnchored`].
    #[serde(default)]
    pub replay_anchored: bool,
    /// Optional hex-encoded rolling BLAKE3 `trace_hash` captured when this artifact was saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_hash: Option<String>,
}

impl ReproArtifact {
    /// Serializes this `.detrepro` artifact as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), DetError> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stem = path.file_name().and_then(|n| n.to_str()).unwrap_or("repro");
        let pid = std::process::id();
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = format!(".{pid}.{seq}.tmp");
        let max_stem = 255usize.saturating_sub(1 + suffix.len());
        let mut short_stem = stem;
        if short_stem.len() > max_stem {
            let mut end = max_stem;
            while end > 0 && !short_stem.is_char_boundary(end) {
                end -= 1;
            }
            short_stem = &short_stem[..end];
        }
        let tmp = parent.join(format!(".{short_stem}{suffix}"));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        let write_res = (|| -> Result<(), DetError> {
            serde_json::to_writer_pretty(&mut f, self)
                .map_err(|e| DetError::Simulation(format!("save repro: {e}")))?;
            f.sync_all()?;
            Ok(())
        })();
        drop(f);
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        Ok(())
    }

    /// Loads and deserializes a `.detrepro` artifact from disk, validating `schema_version`.
    pub fn load(path: &Path) -> Result<Self, DetError> {
        let f = File::open(path)?;
        let repro: Self = serde_json::from_reader(f)
            .map_err(|e| DetError::Simulation(format!("load repro: {e}")))?;
        if repro.schema_version == 0 || repro.schema_version > REPRO_SCHEMA_VERSION {
            return Err(DetError::Simulation(format!(
                "unsupported .detrepro schema_version={} (supported: 1..={REPRO_SCHEMA_VERSION})",
                repro.schema_version
            )));
        }
        Ok(repro)
    }

    /// Returns the deterministic [`detwasm_types::RngVersion`] corresponding to this artifact's
    /// `schema_version` (`V1LegacyModulo` for v0.3 schema v1; `V2LemireUnbiased` for v0.4+ schema v2).
    pub fn rng_version(&self) -> detwasm_types::RngVersion {
        if self.schema_version <= 1 {
            detwasm_types::RngVersion::V1LegacyModulo
        } else {
            detwasm_types::RngVersion::V2LemireUnbiased
        }
    }

    /// Builds the exact [`detwasm_sim::FaultTapeMode`] required to replay this artifact
    /// (`ReplayAnchored` when `replay_anchored` is `true`, otherwise `Replay`).
    pub fn fault_tape_mode(&self) -> detwasm_sim::FaultTapeMode {
        if self.replay_anchored {
            detwasm_sim::FaultTapeMode::ReplayAnchored(self.fault_tape.clone())
        } else {
            detwasm_sim::FaultTapeMode::Replay(self.fault_tape.clone())
        }
    }

    /// Verifies that `wasm_bytes` matches the recorded `wasm_blake3` digest before replay or shrink.
    pub fn verify_wasm_bytes(&self, wasm_bytes: &[u8]) -> Result<(), DetError> {
        let actual = PageHash(*blake3::hash(wasm_bytes).as_bytes()).to_hex();
        if actual != self.wasm_blake3 {
            return Err(DetError::Simulation(format!(
                "wasm BLAKE3 mismatch: repro expects {}, got {} (use --wasm to point to the exact binary)",
                self.wasm_blake3, actual
            )));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use crate::shrink::first_divergence_step;
    use crate::trace::{diff_traces, export_trace_json, read_dettrace, write_dettrace};
    use detwasm_sim::{FaultOp, HostOutbox, NetMessage, SimCluster, SimNode, SometimesSummary};
    use detwasm_snap::{NodeSnapshot, PageTree};
    use detwasm_types::{
        DetRng, IncarnationId, NodeId, SeqId, SimTimeNs, StepOutcome, TraceEntry, trace_kind,
    };

    fn fault(step: u64, node: u32) -> ScheduledFault {
        ScheduledFault {
            trigger_step: step,
            deliver_at: SimTimeNs::from_ms(step * 10),
            target: NodeId(node),
            op: FaultOp::CrashNode {
                restart_delay_ms: 50,
            },
        }
    }

    fn entry(seq_id: u64, time_ns: u64, node_id: u16, event_kind: u16, tag: u8) -> TraceEntry {
        TraceEntry {
            sim_time_ns: time_ns,
            seq_id,
            node_id,
            event_kind,
            flags: 0,
            payload_ref: 0,
            payload_hash: [tag; 16],
            state_merkle_root: [0; 32],
        }
    }

    /// Minimal synthetic actor used to test `run_swarm` and `shrink_fault_tape` without Wasmtime.
    struct SyntheticNode {
        id: NodeId,
        inc: IncarnationId,
        rng: DetRng,
        /// Emits a stale-term commit once `inc >= trigger_inc`.
        trigger_inc: u64,
        fail_seed: Option<u64>,
        seed: Seed64,
    }

    impl SyntheticNode {
        fn new(id: NodeId, seed: Seed64, trigger_inc: u64, fail_seed: Option<u64>) -> Self {
            Self {
                id,
                inc: IncarnationId(0),
                rng: seed.derive_node_rng(id, IncarnationId(0)),
                trigger_inc,
                fail_seed,
                seed,
            }
        }
    }

    impl SimNode for SyntheticNode {
        fn node_id(&self) -> NodeId {
            self.id
        }
        fn incarnation(&self) -> IncarnationId {
            self.inc
        }
        fn is_quiescent(&self) -> bool {
            true
        }
        fn call_init(&mut self, _num_nodes: u32, _bug_mode: i32) -> Result<StepOutcome, DetError> {
            Ok(StepOutcome::Completed { consumed_fuel: 1 })
        }
        fn call_tick(
            &mut self,
            _now: SimTimeNs,
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
            let mut out = HostOutbox::default();
            if self.id.0 == 0 {
                // Node 0 always commits key=1 at term=10.
                out.commits.push((10, 1, 100));
            } else if self.id.0 == 1 {
                let seed_hit = self.fail_seed.is_some_and(|fs| self.seed.0 >= fs);
                if self.inc.0 >= self.trigger_inc || seed_hit {
                    // Stale term=2 after term=10 triggers STALE_LEADER_SPLIT_BRAIN.
                    out.commits.push((2, 1, 200));
                }
            }
            Ok((StepOutcome::Completed { consumed_fuel: 5 }, out))
        }
        fn call_msg(
            &mut self,
            _now: SimTimeNs,
            _msg: &NetMessage,
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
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
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
            Ok((
                StepOutcome::Completed { consumed_fuel: 1 },
                HostOutbox::default(),
            ))
        }
        fn simulate_crash_and_restart(
            &mut self,
            next_inc: IncarnationId,
            new_rng: DetRng,
        ) -> Result<(), DetError> {
            self.inc = next_inc;
            self.rng = new_rng;
            Ok(())
        }
        fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
            let mem = PageTree::empty(4096);
            let globals = BTreeMap::new();
            let tables = BTreeMap::new();
            let rng = self.rng.snapshot();
            let state_hash =
                NodeSnapshot::compute_hash(self.id, self.inc, &mem, &globals, &tables, &rng);
            Ok((
                NodeSnapshot {
                    node_id: self.id,
                    incarnation: self.inc,
                    memory: mem,
                    globals: Arc::new(globals),
                    tables: Arc::new(tables),
                    rng,
                    fault_rng: None,
                    state_hash,
                },
                0,
            ))
        }
        fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
            self.inc = snap.incarnation;
            self.rng = DetRng::restore(&snap.rng);
            Ok(0)
        }
    }

    #[test]
    fn divergence_step_handles_same_step_faults_and_prefixes() {
        let base = vec![fault(10, 0), fault(10, 1), fault(25, 2)];
        // Prefix of length 1 when index 1 shares step 10 MUST return 10, not 11.
        assert_eq!(first_divergence_step(&base, &base[..1]), 10);
        // Removing index 2 diverges at step 25.
        assert_eq!(first_divergence_step(&base, &base[..2]), 25);
        // Empty candidate diverges at step 10.
        assert_eq!(first_divergence_step(&base, &[]), 10);
        // Identical tapes return u64::MAX.
        assert_eq!(first_divergence_step(&base, &base), u64::MAX);
    }

    #[test]
    fn failure_signature_matches_exact_key_clause_without_prefix_collision() {
        let v1 = InvariantViolation {
            kind: "STALE_LEADER_SPLIT_BRAIN".into(),
            sim_time_ns: SimTimeNs::ZERO,
            seq_id: SeqId(1),
            message: "Node 1 committed key=1 val=10 in stale term=1".into(),
            wasm_backtrace: Vec::new(),
        };
        let v10 = InvariantViolation {
            kind: "STALE_LEADER_SPLIT_BRAIN".into(),
            sim_time_ns: SimTimeNs::ZERO,
            seq_id: SeqId(2),
            message: "Node 1 committed key=10 val=10 in stale term=1".into(),
            wasm_backtrace: Vec::new(),
        };
        let sig = FailureSignature::from_violation(&v1);
        assert_eq!(sig.key_clause.as_deref(), Some("key=1"));
        assert!(sig.matches(&v1));
        assert!(
            !sig.matches(&v10),
            "key=1 must NOT match key=10 via substring"
        );
    }

    #[test]
    fn repro_artifact_save_load_and_digest_verification() {
        let good_bytes = b"\0asm\x01\x00\x00\x00";
        let digest = PageHash(*blake3::hash(good_bytes).as_bytes()).to_hex();
        let art = ReproArtifact {
            schema_version: REPRO_SCHEMA_VERSION,
            wasm_path: "guest.wasm".into(),
            wasm_blake3: digest,
            seed: Seed64(1),
            num_nodes: 3,
            bug_mode: 1,
            max_steps: 100,
            chaos: ChaosConfig::default(),
            fault_tape: vec![fault(5, 1)],
            original_fault_count: 4,
            violation: InvariantViolation {
                kind: "TEST".into(),
                sim_time_ns: SimTimeNs::ZERO,
                seq_id: SeqId(0),
                message: "boom".into(),
                wasm_backtrace: Vec::new(),
            },
            merkle_root: PageHash::ZERO.to_hex(),
            branch_chain: Vec::new(),
            replay_anchored: true,
            trace_hash: None,
        };
        let path = std::env::temp_dir().join(format!("detwasm_repro_{}.json", std::process::id()));
        art.save(&path).unwrap();
        let loaded = ReproArtifact::load(&path).unwrap();
        assert_eq!(loaded.schema_version, 2);
        assert_eq!(loaded.seed, Seed64(1));
        assert_eq!(loaded.fault_tape.len(), 1);
        assert!(loaded.replay_anchored);
        assert!(matches!(
            loaded.fault_tape_mode(),
            detwasm_sim::FaultTapeMode::ReplayAnchored(_)
        ));
        assert!(loaded.verify_wasm_bytes(good_bytes).is_ok());
        assert!(loaded.verify_wasm_bytes(b"different-wasm").is_err());

        // Legacy v1 JSON without `schema_version` or `replay_anchored` must deserialize cleanly.
        let mut raw_val: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        raw_val.as_object_mut().unwrap().remove("schema_version");
        raw_val.as_object_mut().unwrap().remove("replay_anchored");
        let v1_loaded: ReproArtifact = serde_json::from_value(raw_val).unwrap();
        assert_eq!(v1_loaded.schema_version, 1);
        assert!(!v1_loaded.replay_anchored);
        assert!(matches!(
            v1_loaded.fault_tape_mode(),
            detwasm_sim::FaultTapeMode::Replay(_)
        ));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn run_swarm_stop_on_first_deterministically_returns_lowest_failing_seed() {
        let cfg = SwarmConfig {
            base_seed: 100,
            total_seeds: 20,
            workers: 4,
            max_steps_per_seed: 10,
            stop_on_first: true,
            required_sometimes: vec!["commit_recorded".into()],
        };
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        // Seeds >= 107 fail across 4 concurrent workers; `stop_on_first` must ALWAYS return 107.
        let report = run_swarm(&cfg, |seed| {
            SimCluster::new(
                seed,
                vec![
                    SyntheticNode::new(NodeId(0), seed, u64::MAX, None),
                    SyntheticNode::new(NodeId(1), seed, u64::MAX, Some(107)),
                ],
                chaos.clone(),
                0,
            )
        })
        .unwrap();
        assert_eq!(report.failures.len(), 1);
        assert_eq!(report.failures[0].seed, Seed64(107));
        assert!(report.missing_sometimes.is_empty());
    }

    #[test]
    fn shrink_fault_tape_reduces_noise_and_minimizes_restart_delay() {
        let seed = Seed64(500);
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        // Only crashing Node 1 (which bumps its incarnation to 1) triggers the bug;
        // the other 4 faults are pure noise, and restart_delay_ms can shrink from 80 -> 0.
        let noisy_tape = vec![
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(12),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 2,
                deliver_at: SimTimeNs::from_ms(13),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: false },
            },
            ScheduledFault {
                trigger_step: 4,
                deliver_at: SimTimeNs::from_ms(15),
                target: NodeId(1),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 80,
                },
            },
            ScheduledFault {
                trigger_step: 6,
                deliver_at: SimTimeNs::from_ms(20),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 50,
                deliver_at: SimTimeNs::from_ms(200),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 40,
                },
            },
        ];

        let res = shrink_fault_tape(
            |mode| {
                SimCluster::with_fault_mode(
                    seed,
                    vec![
                        SyntheticNode::new(NodeId(0), seed, u64::MAX, None),
                        SyntheticNode::new(NodeId(1), seed, 1, None),
                    ],
                    chaos.clone(),
                    0,
                    mode,
                )
            },
            &noisy_tape,
            "STALE_LEADER_SPLIT_BRAIN",
            100,
            &ShrinkConfig {
                snap_interval: 2,
                max_evals: 100,
                step_slack: 20,
            },
        )
        .unwrap();

        assert_eq!(res.original_faults, 5);
        assert_eq!(res.minimal_faults.len(), 1);
        assert_eq!(res.minimal_faults[0].target, NodeId(1));
        assert_eq!(
            res.minimal_faults[0].op,
            FaultOp::CrashNode {
                restart_delay_ms: 0
            }
        );
        assert!(res.snapshots_cached >= 2);
    }

    #[test]
    fn shrink_fault_tape_with_branches_preserves_branch_chain_and_replay_mode() {
        let seed = Seed64(501);
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let branch_chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 500_000, // Would inject random crashes if branch wiped Replay mode!
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let branches = vec![BranchStep {
            at_step: 2,
            branch_seed: Seed64(999),
            chaos: branch_chaos,
        }];
        let noisy_tape = vec![
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(12),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 4,
                deliver_at: SimTimeNs::from_ms(15),
                target: NodeId(1),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 40,
                },
            },
            ScheduledFault {
                trigger_step: 6,
                deliver_at: SimTimeNs::from_ms(20),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: false },
            },
        ];

        let res = shrink_fault_tape_with_branches(
            |mode| {
                SimCluster::with_fault_mode(
                    seed,
                    vec![
                        SyntheticNode::new(NodeId(0), seed, u64::MAX, None),
                        SyntheticNode::new(NodeId(1), seed, 1, None),
                    ],
                    chaos.clone(),
                    0,
                    mode,
                )
            },
            &noisy_tape,
            &branches,
            "STALE_LEADER_SPLIT_BRAIN",
            100,
            &ShrinkConfig {
                snap_interval: 2,
                max_evals: 100,
                step_slack: 20,
            },
            ShrinkAlgorithm::ProbDd,
        )
        .unwrap();

        // Must preserve Replay mode across the branch step (not wipe it to Record) and shrink to 1 fault.
        assert_eq!(res.minimal_faults.len(), 1);
        assert_eq!(res.minimal_faults[0].target, NodeId(1));
        assert_eq!(
            res.minimal_faults[0].op,
            FaultOp::CrashNode {
                restart_delay_ms: 0
            }
        );
    }

    #[test]
    fn dettrace_binary_roundtrip_diff_and_json_export() {
        let dir = std::env::temp_dir();
        let path_a = dir.join("detwasm_unit_a.dettrace");
        let path_b = dir.join("detwasm_unit_b.dettrace");
        let path_json = dir.join("detwasm_unit_a.json");

        let e0 = entry(0, 10_000_000, 0, trace_kind::TICK, 1);
        let e1 = entry(1, 20_000_000, 1, trace_kind::COMMIT, 2);
        let e2_a = entry(2, 30_000_000, 2, trace_kind::DELIVER_MSG, 3);
        let e2_b = entry(2, 30_000_000, 2, trace_kind::DELIVER_MSG, 9);

        let wasm_hash = PageHash([0xAA; 32]);
        write_dettrace(&path_a, Seed64(7), wasm_hash, &[e0, e1, e2_a]).expect("write a");
        write_dettrace(&path_b, Seed64(7), wasm_hash, &[e0, e1, e2_b]).expect("write b");

        let trace_a = read_dettrace(&path_a).expect("read a");
        let trace_b = read_dettrace(&path_b).expect("read b");
        assert_eq!(trace_a.header.seed, Seed64(7));
        assert_eq!(trace_a.header.entry_count, 3);
        assert_eq!(trace_a.entries, vec![e0, e1, e2_a]);

        assert!(diff_traces(&trace_a.entries, &trace_a.entries).is_none());
        let diff = diff_traces(&trace_a.entries, &trace_b.entries).expect("must detect divergence");
        assert_eq!(diff.index, 2);
        assert_eq!(diff.reason, "payload_hash mismatch");
        assert_eq!(diff.left_kind.as_deref(), Some("DeliverMsg"));

        export_trace_json(&path_json, &trace_a.entries).expect("export json");
        let json_text = std::fs::read_to_string(&path_json).expect("read json");
        assert!(json_text.contains("\"Commit\""));

        let _ = std::fs::remove_file(&path_a);
        let _ = std::fs::remove_file(&path_b);
        let _ = std::fs::remove_file(&path_json);
    }

    #[test]
    fn sometimes_summary_detects_vacuous_properties() {
        let mut s = SometimesSummary::default();
        s.hit("commit_succeeded");
        s.hit("partition_applied");
        assert!(
            s.missing(&["commit_succeeded", "partition_applied"])
                .is_empty()
        );
        assert_eq!(
            s.missing(&["commit_succeeded", "node_restarted"]),
            vec!["node_restarted".to_string()]
        );
    }
}
