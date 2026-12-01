#![deny(clippy::disallowed_types)]

pub mod oracle;
pub mod trace;

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use detwasm_sim::{
    ChaosConfig, FaultTapeMode, InvariantViolation, ScheduledFault, SimCluster, SimNode,
    SometimesSummary,
};
use detwasm_types::{DetError, PageHash, Seed64, SnapshotId};
use serde::{Deserialize, Serialize};

/// Portable `.detrepro` artifact for reproducing or shrinking a failing seed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproArtifact {
    pub wasm_path: String,
    pub wasm_blake3: String,
    pub seed: Seed64,
    pub num_nodes: u32,
    pub bug_mode: i32,
    pub max_steps: u64,
    pub chaos: ChaosConfig,
    pub fault_tape: Vec<ScheduledFault>,
    pub original_fault_count: usize,
    pub violation: InvariantViolation,
    pub merkle_root: String,
}

impl ReproArtifact {
    pub fn save(&self, path: &Path) -> Result<(), DetError> {
        let f = File::create(path)?;
        serde_json::to_writer_pretty(f, self)
            .map_err(|e| DetError::Simulation(format!("save repro: {e}")))
    }

    pub fn load(path: &Path) -> Result<Self, DetError> {
        let f = File::open(path)?;
        serde_json::from_reader(f).map_err(|e| DetError::Simulation(format!("load repro: {e}")))
    }

    /// Verify that `wasm_bytes` matches the recorded `wasm_blake3` digest before replay or shrink.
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

#[derive(Debug, Clone)]
pub struct SwarmConfig {
    pub base_seed: u64,
    pub total_seeds: u64,
    pub workers: usize,
    pub max_steps_per_seed: u64,
    pub stop_on_first: bool,
    pub required_sometimes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SwarmFailure {
    pub seed: Seed64,
    pub steps: u64,
    pub violation: InvariantViolation,
    pub recorded_faults: Vec<ScheduledFault>,
    pub merkle_root: PageHash,
}

#[derive(Debug, Clone)]
pub struct SwarmReport {
    pub seeds_executed: u64,
    pub failures: Vec<SwarmFailure>,
    pub sometimes: SometimesSummary,
    pub missing_sometimes: Vec<String>,
}

/// Multi-core parallel swarm runner: each OS worker thread runs an independent single-threaded
/// `SimCluster<N>` with zero shared mutable simulation state.
pub fn run_swarm<N, F>(cfg: &SwarmConfig, factory: F) -> Result<SwarmReport, DetError>
where
    N: SimNode,
    F: Fn(Seed64) -> Result<SimCluster<N>, DetError> + Sync,
{
    let workers = cfg.workers.max(1);
    let next_offset = AtomicU64::new(0);
    let fatal_err_flag = AtomicBool::new(false);
    // Scheduling-deterministic early-stop bound: when `stop_on_first` is enabled, any failure
    // at `offset` lowers this bound via `fetch_min`, guaranteeing all offsets `< earliest` finish
    // so the lowest failing seed is ALWAYS returned regardless of OS thread scheduling.
    let earliest_fail_offset = AtomicU64::new(u64::MAX);
    let executed = AtomicU64::new(0);
    let failures: Mutex<Vec<SwarmFailure>> = Mutex::new(Vec::new());
    let merged_sometimes: Mutex<SometimesSummary> = Mutex::new(SometimesSummary::default());
    let first_err: Mutex<Option<DetError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local_sometimes = SometimesSummary::default();
                let mut local_failures = Vec::new();
                loop {
                    if fatal_err_flag.load(Ordering::Acquire) {
                        break;
                    }
                    let offset = next_offset.fetch_add(1, Ordering::Relaxed);
                    if offset >= cfg.total_seeds {
                        break;
                    }
                    if cfg.stop_on_first && offset >= earliest_fail_offset.load(Ordering::Acquire) {
                        break;
                    }
                    let seed = Seed64(cfg.base_seed.wrapping_add(offset));
                    let mut cluster = match factory(seed) {
                        Ok(c) => c,
                        Err(e) => {
                            let mut err_slot = first_err.lock().unwrap();
                            if err_slot.is_none() {
                                *err_slot = Some(e);
                            }
                            fatal_err_flag.store(true, Ordering::Release);
                            break;
                        }
                    };
                    let report = match cluster.run(cfg.max_steps_per_seed, true) {
                        Ok(r) => r,
                        Err(e) => {
                            let mut err_slot = first_err.lock().unwrap();
                            if err_slot.is_none() {
                                *err_slot = Some(e);
                            }
                            fatal_err_flag.store(true, Ordering::Release);
                            break;
                        }
                    };
                    executed.fetch_add(1, Ordering::Relaxed);
                    local_sometimes.merge(&report.sometimes);
                    if let Some(v) = report.violations.into_iter().next() {
                        local_failures.push(SwarmFailure {
                            seed,
                            steps: report.steps,
                            violation: v,
                            recorded_faults: report.recorded_faults,
                            merkle_root: report.cluster_merkle_root,
                        });
                        if cfg.stop_on_first {
                            earliest_fail_offset.fetch_min(offset, Ordering::AcqRel);
                        }
                    }
                }
                if !local_failures.is_empty() {
                    failures.lock().unwrap().extend(local_failures);
                }
                merged_sometimes.lock().unwrap().merge(&local_sometimes);
            });
        }
    });

    if let Some(e) = first_err.into_inner().unwrap() {
        return Err(e);
    }

    let mut all_failures = failures.into_inner().unwrap();
    // Sort deterministically by seed; under `stop_on_first`, keep strictly the lowest failing seed.
    all_failures.sort_by_key(|f| f.seed);
    if cfg.stop_on_first && all_failures.len() > 1 {
        all_failures.truncate(1);
    }
    let sometimes = merged_sometimes.into_inner().unwrap();
    let req_refs: Vec<&str> = cfg.required_sometimes.iter().map(String::as_str).collect();
    let missing_sometimes = sometimes.missing(&req_refs);

    Ok(SwarmReport {
        seeds_executed: executed.load(Ordering::Acquire),
        failures: all_failures,
        sometimes,
        missing_sometimes,
    })
}

/// Structured failure identity used by the fault shrinker so reductions preserve
/// the same failure class and target property rather than drifting to an unrelated bug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignature {
    pub kind: String,
    pub key_clause: Option<String>,
}

impl FailureSignature {
    pub fn from_violation(v: &InvariantViolation) -> Self {
        // Extract normalized `key=<N>` clause when present so KV/Raft bugs stay bound to the same key.
        let key_clause = v
            .message
            .split_whitespace()
            .find(|tok| tok.starts_with("key="))
            .map(ToString::to_string);
        Self {
            kind: v.kind.clone(),
            key_clause,
        }
    }

    pub fn matches(&self, v: &InvariantViolation) -> bool {
        if v.kind != self.kind {
            return false;
        }
        match &self.key_clause {
            Some(kc) => v.message.contains(kc.as_str()),
            None => true,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShrinkConfig {
    pub snap_interval: u64,
    pub max_evals: usize,
    pub step_slack: u64,
}

impl Default for ShrinkConfig {
    fn default() -> Self {
        Self {
            snap_interval: 64,
            max_evals: 200,
            step_slack: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ShrinkResult {
    pub original_faults: usize,
    pub minimal_faults: Vec<ScheduledFault>,
    pub evals: usize,
    pub snapshots_cached: usize,
    pub steps_skipped_via_snap: u64,
    pub reproduced_violation: InvariantViolation,
}

/// Earliest simulation step at which `cand` can diverge from `base_tape`.
///
/// Checkpoints are recorded *before* `step_once()` executes at `step`, so restoring any
/// checkpoint with `snap_step <= first_divergence_step(base_tape, cand)` is guaranteed to
/// precede the first differing fault even when multiple faults share the same `trigger_step`.
fn first_divergence_step(base_tape: &[ScheduledFault], cand: &[ScheduledFault]) -> u64 {
    let min_len = base_tape.len().min(cand.len());
    for i in 0..min_len {
        if base_tape[i] != cand[i] {
            return base_tape[i].trigger_step.min(cand[i].trigger_step);
        }
    }
    if base_tape.len() == cand.len() {
        u64::MAX
    } else if base_tape.len() > min_len {
        base_tape[min_len].trigger_step
    } else {
        cand[min_len].trigger_step
    }
}

struct ShrinkEvalState {
    evals: usize,
    steps_skipped_via_snap: u64,
    step_limit: u64,
}

fn eval_candidate<N: SimNode>(
    cand: &[ScheduledFault],
    base_tape: &[ScheduledFault],
    sig: &FailureSignature,
    cluster: &mut SimCluster<N>,
    checkpoints: &BTreeMap<u64, SnapshotId>,
    state: &mut ShrinkEvalState,
) -> Result<Option<InvariantViolation>, DetError> {
    state.evals += 1;
    let diff_step = first_divergence_step(base_tape, cand);

    // Jump to latest CoW checkpoint <= diff_step.
    let (&snap_step, &snap_id) = checkpoints
        .range(..=diff_step)
        .next_back()
        .expect("step 0 checkpoint always exists");
    state.steps_skipped_via_snap += snap_step;

    cluster.restore(snap_id)?;
    let replay_cursor = cand.iter().filter(|f| f.trigger_step < snap_step).count();
    cluster.fault_mode = FaultTapeMode::Replay(cand.to_vec());
    cluster.replay_cursor = replay_cursor;

    while cluster.steps_executed < state.step_limit {
        if !cluster.step_once()? {
            break;
        }
        if let Some(v) = cluster.violations.iter().find(|v| sig.matches(v)) {
            return Ok(Some(v.clone()));
        }
    }
    Ok(None)
}

/// Snapshot-accelerated Zeller `ddmin` fault shrinker.
///
/// Uses `detwasm-snap` CoW checkpoints along the baseline execution so candidate fault tapes
/// jump straight to the latest checkpoint `<= first_divergence_step` instead of replaying from 0.
pub fn shrink_fault_tape<N, F>(
    cluster_factory: F,
    full_tape: &[ScheduledFault],
    target_kind: &str,
    max_steps: u64,
    cfg: &ShrinkConfig,
) -> Result<ShrinkResult, DetError>
where
    N: SimNode,
    F: Fn(FaultTapeMode) -> Result<SimCluster<N>, DetError>,
{
    let original_faults = full_tape.len();

    // Baseline run with periodic CoW snapshots to verify reproducibility and cache checkpoints.
    let mut cluster = cluster_factory(FaultTapeMode::Replay(full_tape.to_vec()))?;
    let mut checkpoints: BTreeMap<u64, SnapshotId> = BTreeMap::new();
    let (s0, _) = cluster.snapshot(None)?;
    checkpoints.insert(0, s0);

    let mut baseline_violation: Option<InvariantViolation> = None;
    let mut fail_step = max_steps;
    for step in 0..max_steps {
        if cfg.snap_interval > 0 && step > 0 && step % cfg.snap_interval == 0 {
            let (sid, _) = cluster.snapshot(None)?;
            checkpoints.insert(step, sid);
        }
        if !cluster.step_once()? {
            break;
        }
        if let Some(v) = cluster.violations.iter().find(|v| v.kind == target_kind) {
            baseline_violation = Some(v.clone());
            fail_step = step + 1;
            break;
        }
    }

    let mut best_violation = baseline_violation.ok_or_else(|| {
        DetError::Simulation(format!(
            "baseline fault tape did not reproduce violation `{target_kind}`"
        ))
    })?;

    let target_sig = FailureSignature::from_violation(&best_violation);

    // Phase 1: Prefix truncation (drop faults scheduled after failure step).
    let mut current: Vec<ScheduledFault> = full_tape
        .iter()
        .filter(|f| f.trigger_step <= fail_step)
        .cloned()
        .collect();

    let mut state = ShrinkEvalState {
        evals: 0,
        steps_skipped_via_snap: 0,
        step_limit: fail_step.saturating_add(cfg.step_slack).min(max_steps),
    };

    // First test empty tape (0 faults) in case the bug triggers without any injected faults.
    if !current.is_empty() && state.evals < cfg.max_evals {
        if let Some(v) = eval_candidate(
            &[],
            full_tape,
            &target_sig,
            &mut cluster,
            &checkpoints,
            &mut state,
        )? {
            return Ok(ShrinkResult {
                original_faults,
                minimal_faults: Vec::new(),
                evals: state.evals,
                snapshots_cached: checkpoints.len(),
                steps_skipped_via_snap: state.steps_skipped_via_snap,
                reproduced_violation: v,
            });
        }
    }

    // Phase 2: Zeller ddmin loop until 1-minimal.
    let mut n = 2usize;
    while current.len() >= 2 && state.evals < cfg.max_evals {
        let chunk_size = current.len().div_ceil(n);
        let mut reduced = false;

        // Try complements (removing one chunk at a time).
        for i in 0..n {
            if state.evals >= cfg.max_evals {
                break;
            }
            let start = i * chunk_size;
            if start >= current.len() {
                break;
            }
            let end = (start + chunk_size).min(current.len());
            let mut cand = Vec::with_capacity(current.len() - (end - start));
            cand.extend_from_slice(&current[..start]);
            cand.extend_from_slice(&current[end..]);

            if let Some(v) = eval_candidate(
                &cand,
                full_tape,
                &target_sig,
                &mut cluster,
                &checkpoints,
                &mut state,
            )? {
                current = cand;
                best_violation = v;
                reduced = true;
                break;
            }
        }

        if reduced {
            n = (n - 1).max(2);
        } else {
            if n >= current.len() {
                break;
            }
            n = (n * 2).min(current.len());
        }
    }

    // Final 1-minimal single-element removal pass (handles len == 1 too).
    let mut i = 0;
    while i < current.len() && state.evals < cfg.max_evals {
        let mut cand = Vec::with_capacity(current.len() - 1);
        cand.extend_from_slice(&current[..i]);
        cand.extend_from_slice(&current[i + 1..]);
        if let Some(v) = eval_candidate(
            &cand,
            full_tape,
            &target_sig,
            &mut cluster,
            &checkpoints,
            &mut state,
        )? {
            current = cand;
            best_violation = v;
        } else {
            i += 1;
        }
    }

    // Phase 3: Binary-search parameter minimization (shrink CrashNode restart_delay_ms).
    for idx in 0..current.len() {
        if state.evals >= cfg.max_evals {
            break;
        }
        let orig_delay = match current[idx].op {
            detwasm_sim::FaultOp::CrashNode { restart_delay_ms } if restart_delay_ms > 0 => {
                restart_delay_ms
            }
            _ => continue,
        };
        let mut lo = 0u64;
        let mut hi = orig_delay;
        while lo < hi && state.evals < cfg.max_evals {
            let mid = lo + (hi - lo) / 2;
            let mut cand = current.clone();
            cand[idx].op = detwasm_sim::FaultOp::CrashNode {
                restart_delay_ms: mid,
            };
            if let Some(v) = eval_candidate(
                &cand,
                full_tape,
                &target_sig,
                &mut cluster,
                &checkpoints,
                &mut state,
            )? {
                current = cand;
                best_violation = v;
                hi = mid;
            } else {
                lo = mid + 1;
            }
        }
    }

    Ok(ShrinkResult {
        original_faults,
        minimal_faults: current,
        evals: state.evals,
        snapshots_cached: checkpoints.len(),
        steps_skipped_via_snap: state.steps_skipped_via_snap,
        reproduced_violation: best_violation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{diff_traces, export_trace_json, read_dettrace, write_dettrace};
    use detwasm_sim::FaultOp;
    use detwasm_types::{trace_kind, NodeId, SimTimeNs, TraceEntry};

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
    fn repro_artifact_rejects_mismatched_wasm_digest() {
        let good_bytes = b"\0asm\x01\x00\x00\x00";
        let digest = PageHash(*blake3::hash(good_bytes).as_bytes()).to_hex();
        let art = ReproArtifact {
            wasm_path: "guest.wasm".into(),
            wasm_blake3: digest,
            seed: Seed64(1),
            num_nodes: 3,
            bug_mode: 1,
            max_steps: 100,
            chaos: ChaosConfig::default(),
            fault_tape: Vec::new(),
            original_fault_count: 0,
            violation: InvariantViolation {
                kind: "TEST".into(),
                sim_time_ns: SimTimeNs::ZERO,
                seq_id: detwasm_types::SeqId(0),
                message: "boom".into(),
            },
            merkle_root: String::new(),
        };
        assert!(art.verify_wasm_bytes(good_bytes).is_ok());
        assert!(art.verify_wasm_bytes(b"different-wasm").is_err());
    }

    #[test]
    fn sometimes_summary_detects_vacuous_properties() {
        let mut s = SometimesSummary::default();
        s.hit("commit_succeeded");
        s.hit("partition_applied");
        assert!(s
            .missing(&["commit_succeeded", "partition_applied"])
            .is_empty());
        assert_eq!(
            s.missing(&["commit_succeeded", "node_restarted"]),
            vec!["node_restarted".to_string()]
        );
    }
}
