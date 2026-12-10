#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Snapshot-accelerated fault-tape shrinking (`ProbDD` and `ddmin`).

use std::collections::{BTreeMap, BTreeSet};

use detwasm_sim::{FaultTapeMode, InvariantViolation, ScheduledFault, SimCluster, SimNode};
use detwasm_types::{DetError, SnapshotId};
use serde::{Deserialize, Serialize};

use crate::BranchStep;

/// Structured failure identity used by the fault shrinker so reductions preserve
/// the same failure class and target property rather than drifting to an unrelated bug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FailureSignature {
    /// Violation kind string (`InvariantViolation::kind`).
    pub kind: String,
    /// Optional normalized `key=<N>` token extracted from the violation message.
    pub key_clause: Option<String>,
}

impl FailureSignature {
    /// Extracts a normalized failure signature from a baseline [`InvariantViolation`].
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

    /// Returns `true` iff `v` matches both the violation kind and (when present) exact `key=<N>` token.
    pub fn matches(&self, v: &InvariantViolation) -> bool {
        if v.kind != self.kind {
            return false;
        }
        match &self.key_clause {
            Some(kc) => v.message.split_whitespace().any(|tok| tok == kc.as_str()),
            None => true,
        }
    }
}

/// Reduction search strategy used by [`shrink_fault_tape_with_algorithm`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShrinkAlgorithm {
    /// Bayesian Probabilistic Delta Debugging (Wang et al., ESEC/FSE '21): $O(n)$ expected evals.
    #[default]
    ProbDd,
    /// Classic Zeller `ddmin` binary-splitting delta debugger.
    Ddmin,
}

/// Tuning parameters for [`shrink_fault_tape`].
#[derive(Debug, Clone)]
pub struct ShrinkConfig {
    /// Baseline step interval between cached CoW snapshots (`0` disables periodic checkpoints).
    pub snap_interval: u64,
    /// Hard cap on candidate evaluations before returning the best reduction found so far.
    pub max_evals: usize,
    /// Extra steps allowed beyond the baseline failure step in case fault removal shifts timing.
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

/// Result returned by [`shrink_fault_tape`].
#[derive(Debug, Clone)]
pub struct ShrinkResult {
    /// Length of the original input fault tape.
    pub original_faults: usize,
    /// 1-minimal fault tape that still reproduces the target failure signature.
    pub minimal_faults: Vec<ScheduledFault>,
    /// Number of candidate replays evaluated.
    pub evals: usize,
    /// Number of CoW checkpoints cached along the baseline run.
    pub snapshots_cached: usize,
    /// Cumulative simulation steps skipped by restoring cached checkpoints.
    pub steps_skipped_via_snap: u64,
    /// Violation reproduced by `minimal_faults`.
    pub reproduced_violation: InvariantViolation,
}

/// Earliest simulation step at which `cand` can diverge from `base_tape`.
///
/// Checkpoints are recorded *before* `step_once()` executes at `step`, so restoring any
/// checkpoint with `snap_step <= first_divergence_step(base_tape, cand)` is guaranteed to
/// precede the first differing fault even when multiple faults share the same `trigger_step`.
pub(crate) fn first_divergence_step(base_tape: &[ScheduledFault], cand: &[ScheduledFault]) -> u64 {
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
    branch_chain: &[BranchStep],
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
    let mut branch_cursor = branch_chain
        .iter()
        .filter(|st| st.at_step < snap_step)
        .count();

    while cluster.steps_executed < state.step_limit {
        while branch_cursor < branch_chain.len()
            && branch_chain[branch_cursor].at_step <= cluster.steps_executed
        {
            let st = &branch_chain[branch_cursor];
            cluster.apply_branch_replay(st.branch_seed, st.chaos.clone());
            branch_cursor += 1;
        }
        if !cluster.step_once()? {
            break;
        }
        if let Some(v) = cluster.violations.iter().find(|v| sig.matches(v)) {
            return Ok(Some(v.clone()));
        }
    }
    Ok(None)
}

/// Snapshot-accelerated ProbDD (ESEC/FSE '21) fault shrinker with CoW checkpoint jumping
/// and mandatory cold-replay verification from step 0.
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
    shrink_fault_tape_with_branches(
        cluster_factory,
        full_tape,
        &[],
        target_kind,
        max_steps,
        cfg,
        ShrinkAlgorithm::ProbDd,
    )
}

/// Snapshot-accelerated fault shrinker supporting both [`ShrinkAlgorithm::ProbDd`] and
/// [`ShrinkAlgorithm::Ddmin`], with automatic time-anchored fallback and cold-replay verification.
pub fn shrink_fault_tape_with_algorithm<N, F>(
    cluster_factory: F,
    full_tape: &[ScheduledFault],
    target_kind: &str,
    max_steps: u64,
    cfg: &ShrinkConfig,
    algorithm: ShrinkAlgorithm,
) -> Result<ShrinkResult, DetError>
where
    N: SimNode,
    F: Fn(FaultTapeMode) -> Result<SimCluster<N>, DetError>,
{
    shrink_fault_tape_with_branches(
        cluster_factory,
        full_tape,
        &[],
        target_kind,
        max_steps,
        cfg,
        algorithm,
    )
}

/// Snapshot-accelerated fault shrinker that also replays recorded guided-swarm
/// [`BranchStep`] transitions across baseline capture, CoW checkpoint jumps, and cold replay.
pub fn shrink_fault_tape_with_branches<N, F>(
    cluster_factory: F,
    full_tape: &[ScheduledFault],
    branch_chain: &[BranchStep],
    target_kind: &str,
    max_steps: u64,
    cfg: &ShrinkConfig,
    algorithm: ShrinkAlgorithm,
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
    let mut branch_cursor = 0usize;
    for step in 0..max_steps {
        if cfg.snap_interval > 0 && step > 0 && step % cfg.snap_interval == 0 {
            let (sid, _) = cluster.snapshot(None)?;
            checkpoints.insert(step, sid);
        }
        while branch_cursor < branch_chain.len() && branch_chain[branch_cursor].at_step <= step {
            let st = &branch_chain[branch_cursor];
            cluster.apply_branch_replay(st.branch_seed, st.chaos.clone());
            branch_cursor += 1;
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
    if !current.is_empty()
        && state.evals < cfg.max_evals
        && let Some(v) = eval_candidate(
            &[],
            full_tape,
            branch_chain,
            &target_sig,
            &mut cluster,
            &checkpoints,
            &mut state,
        )?
    {
        return Ok(ShrinkResult {
            original_faults,
            minimal_faults: Vec::new(),
            evals: state.evals,
            snapshots_cached: checkpoints.len(),
            steps_skipped_via_snap: state.steps_skipped_via_snap,
            reproduced_violation: v,
        });
    }

    // Phase 2: ProbDD (ESEC/FSE '21) or Zeller ddmin reduction loop.
    match algorithm {
        ShrinkAlgorithm::ProbDd => {
            // Maintain per-fault inclusion probability p[i] in (0, 1].
            let mut probs: Vec<f64> = vec![0.1; current.len()];
            while !current.is_empty() && state.evals < cfg.max_evals {
                let mut order: Vec<usize> =
                    (0..current.len()).filter(|&i| probs[i] < 1.0).collect();
                if order.is_empty() {
                    break;
                }
                order.sort_by(|&a, &b| probs[a].total_cmp(&probs[b]).then_with(|| a.cmp(&b)));

                let mut best_k = 1usize;
                let mut best_gain = -1.0_f64;
                let mut prod = 1.0_f64;
                let mut best_prod = 1.0_f64;
                for (rank, &idx) in order.iter().enumerate() {
                    prod *= 1.0 - probs[idx];
                    let k = rank + 1;
                    let gain = (k as f64) * prod;
                    if gain > best_gain {
                        best_gain = gain;
                        best_k = k;
                        best_prod = prod;
                    }
                }

                let drop_set: BTreeSet<usize> = order[..best_k].iter().copied().collect();
                let mut cand = Vec::with_capacity(current.len() - drop_set.len());
                for (idx, f) in current.iter().enumerate() {
                    if !drop_set.contains(&idx) {
                        cand.push(f.clone());
                    }
                }

                if let Some(v) = eval_candidate(
                    &cand,
                    full_tape,
                    branch_chain,
                    &target_sig,
                    &mut cluster,
                    &checkpoints,
                    &mut state,
                )? {
                    let mut next_probs = Vec::with_capacity(cand.len());
                    for (idx, p) in probs.iter().enumerate() {
                        if !drop_set.contains(&idx) {
                            next_probs.push(*p);
                        }
                    }
                    current = cand;
                    probs = next_probs;
                    best_violation = v;
                } else if best_k == 1 {
                    probs[order[0]] = 1.0;
                } else {
                    let denom = (1.0 - best_prod).max(1e-9);
                    for &idx in &order[..best_k] {
                        probs[idx] = (probs[idx] / denom).min(1.0);
                    }
                }
            }
        }
        ShrinkAlgorithm::Ddmin => {
            let mut n = 2usize;
            while current.len() >= 2 && state.evals < cfg.max_evals {
                let chunk_size = current.len().div_ceil(n);
                let mut reduced = false;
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
                        branch_chain,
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
            branch_chain,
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
                branch_chain,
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

    // Final cold-replay verification from step 0 so the returned minimal tape is guaranteed
    // to reproduce cleanly without relying on baseline CoW snapshots.
    let mut cold_ok = false;
    if let Ok(mut cold) = cluster_factory(FaultTapeMode::Replay(current.clone())) {
        let mut hit = None;
        let mut cold_branch_cursor = 0usize;
        while cold.steps_executed < state.step_limit {
            while cold_branch_cursor < branch_chain.len()
                && branch_chain[cold_branch_cursor].at_step <= cold.steps_executed
            {
                let st = &branch_chain[cold_branch_cursor];
                cold.apply_branch_replay(st.branch_seed, st.chaos.clone());
                cold_branch_cursor += 1;
            }
            if !cold.step_once()? {
                break;
            }
            if let Some(v) = cold
                .violations
                .iter()
                .find(|v| FailureSignature::from_violation(v) == target_sig)
            {
                hit = Some(v.clone());
                break;
            }
        }
        if let Some(v) = hit {
            best_violation = v;
            cold_ok = true;
        }
    }
    if !cold_ok
        && let Ok(mut anchored) = cluster_factory(FaultTapeMode::ReplayAnchored(current.clone()))
    {
        let mut hit = None;
        let mut anchored_branch_cursor = 0usize;
        while anchored.steps_executed < state.step_limit {
            while anchored_branch_cursor < branch_chain.len()
                && branch_chain[anchored_branch_cursor].at_step <= anchored.steps_executed
            {
                let st = &branch_chain[anchored_branch_cursor];
                anchored.apply_branch_replay(st.branch_seed, st.chaos.clone());
                anchored_branch_cursor += 1;
            }
            if !anchored.step_once()? {
                break;
            }
            if let Some(v) = anchored
                .violations
                .iter()
                .find(|v| FailureSignature::from_violation(v) == target_sig)
            {
                hit = Some(v.clone());
                break;
            }
        }
        if let Some(v) = hit {
            best_violation = v;
            cold_ok = true;
        }
    }
    if !cold_ok {
        current = full_tape
            .iter()
            .filter(|f| f.trigger_step <= fail_step)
            .cloned()
            .collect();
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
