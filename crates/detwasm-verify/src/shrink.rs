#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Snapshot-accelerated fault-tape shrinking (`ProbDD` and `ddmin`).

use std::collections::{BTreeMap, BTreeSet};

use detwasm_sim::{FaultTapeMode, InvariantViolation, ScheduledFault, SimCluster, SimNode};
use detwasm_types::{DetError, SnapshotId, TraceEntryV2, trace_kind};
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
            .map(|tok| {
                tok.trim_end_matches(|c: char| !c.is_ascii_alphanumeric())
                    .to_string()
            });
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
            Some(kc) => v.message.split_whitespace().any(|tok| {
                tok.trim_end_matches(|c: char| !c.is_ascii_alphanumeric()) == kc.as_str()
            }),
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
    /// Reduced fault tape that still reproduces the target failure signature (1-minimal when `max_evals` is not exhausted).
    pub minimal_faults: Vec<ScheduledFault>,
    /// Number of candidate replays evaluated.
    pub evals: usize,
    /// Number of CoW checkpoints cached along the baseline run.
    pub snapshots_cached: usize,
    /// Cumulative simulation steps skipped by restoring cached checkpoints.
    pub steps_skipped_via_snap: u64,
    /// Violation reproduced by `minimal_faults`.
    pub reproduced_violation: InvariantViolation,
    /// `true` when cold verification required [`FaultTapeMode::ReplayAnchored`] (virtual-time anchoring).
    pub replay_anchored: bool,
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

/// Walks backward over [`TraceEntryV2::parent_seq_id`] causal links (plus local same-node
/// predecessors at cross-node message receives) from `failure_seq_id` to extract the exact
/// causal cone $C$ of ancestor sequence IDs.
pub fn extract_causal_cone(trace: &[TraceEntryV2], failure_seq_id: u64) -> BTreeSet<u64> {
    let mut parent_by_seq: BTreeMap<u64, u64> = BTreeMap::new();
    let mut node_by_seq: BTreeMap<u64, u32> = BTreeMap::new();
    let mut last_seq_by_node: BTreeMap<u32, u64> = BTreeMap::new();
    let mut local_prev_by_seq: BTreeMap<u64, u64> = BTreeMap::new();

    for ev in trace {
        let seq = ev.seq_id();
        let parent = ev.parent_seq_id();
        let node = ev.node_id();
        // Never allow a self-loop sub-event with a duplicate seq_id to clobber a valid parent.
        if parent != seq {
            parent_by_seq.insert(seq, parent);
        } else {
            parent_by_seq.entry(seq).or_insert(parent);
        }
        node_by_seq.entry(seq).or_insert(node);
        if node < detwasm_types::node_sentinel::HOST {
            if let Some(&prev) = last_seq_by_node.get(&node)
                && prev != seq
            {
                local_prev_by_seq.entry(seq).or_insert(prev);
            }
            last_seq_by_node.insert(node, seq);
        }
    }

    let mut cone = BTreeSet::new();
    let mut stack = Vec::new();
    if failure_seq_id != 0 {
        stack.push(failure_seq_id);
    }
    while let Some(cur) = stack.pop() {
        if cur == 0 || !cone.insert(cur) {
            continue;
        }
        if let Some(parent) = parent_by_seq.get(&cur).copied()
            && parent != 0
            && parent != cur
        {
            stack.push(parent);
            // At a cross-node causal edge (e.g. MessageDeliver whose parent_seq_id points to the
            // remote sender), also walk the receiver's local program-order predecessor so faults
            // injected on the receiving node prior to delivery remain inside the causal cone.
            if let (Some(&cur_node), Some(&parent_node)) =
                (node_by_seq.get(&cur), node_by_seq.get(&parent))
                && cur_node != parent_node
                && let Some(&local_prev) = local_prev_by_seq.get(&cur)
                && local_prev != 0
                && local_prev != cur
            {
                stack.push(local_prev);
            }
        }
    }
    cone
}

/// Computes Adaptive-Prior ProbDD initial inclusion probabilities $\sigma_i \in (0, 1)$
/// from total fault count $n$ and the causal-cone index set $C$.
///
/// - When $C$ is non-empty:
///   - In-cone faults ($i \in C$): $\sigma_{\text{in}} = \min(0.25, 2.5 / |C|)$
///   - Out-of-cone faults ($i \notin C$): $\sigma_{\text{out}} = \min(0.01, 0.5 / n)$
/// - When $C$ is empty: uniform adaptive prior $\sigma_0 = \min(0.15, 2.0 / n)$.
pub fn compute_adaptive_probdd_priors(
    fault_count: usize,
    causal_cone_indices: &BTreeSet<usize>,
) -> Vec<f64> {
    if fault_count == 0 {
        return Vec::new();
    }
    let n = fault_count as f64;
    if causal_cone_indices.is_empty() {
        let p0 = (2.0 / n).clamp(1e-4, 0.15);
        return vec![p0; fault_count];
    }
    let c = causal_cone_indices.len().max(1) as f64;
    let sigma_in = (2.5 / c).clamp(1e-4, 0.25);
    let sigma_out = (0.5 / n).clamp(1e-5, 0.01);
    (0..fault_count)
        .map(|i| {
            if causal_cone_indices.contains(&i) {
                sigma_in
            } else {
                sigma_out
            }
        })
        .collect()
}

struct ShrinkEvalState {
    evals: usize,
    steps_skipped_via_snap: u64,
    step_limit: u64,
    use_anchored: bool,
    anchored_checkpoint_cursors: BTreeMap<u64, usize>,
}

fn first_anchored_divergence_idx(base: &[ScheduledFault], cand: &[ScheduledFault]) -> usize {
    for i in 0..base.len().min(cand.len()) {
        if base[i] != cand[i] {
            return i;
        }
    }
    base.len().min(cand.len())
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

    if state.use_anchored {
        let mut mode = FaultTapeMode::ReplayAnchored(cand.to_vec());
        mode.normalize();
        let norm_cand = match &mode {
            FaultTapeMode::ReplayAnchored(t) => t.as_slice(),
            _ => unreachable!(),
        };
        let diff_idx = first_anchored_divergence_idx(base_tape, norm_cand);
        let (&snap_step, &snap_id) = checkpoints
            .iter()
            .rev()
            .find(|(step, _)| {
                state
                    .anchored_checkpoint_cursors
                    .get(step)
                    .copied()
                    .unwrap_or(usize::MAX)
                    <= diff_idx
            })
            .unwrap_or_else(|| {
                checkpoints
                    .get_key_value(&0)
                    .expect("step 0 checkpoint always exists")
            });
        let restored_cursor = state
            .anchored_checkpoint_cursors
            .get(&snap_step)
            .copied()
            .unwrap_or(0);
        state.steps_skipped_via_snap += snap_step;
        cluster.restore(snap_id)?;
        cluster.fault_mode = mode;
        cluster.replay_cursor = restored_cursor;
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
        return Ok(None);
    }

    let diff_step = first_divergence_step(base_tape, cand);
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
    shrink_fault_tape_with_causal_cone(
        cluster_factory,
        full_tape,
        branch_chain,
        None,
        target_kind,
        max_steps,
        cfg,
        algorithm,
    )
}

/// Snapshot-accelerated Adaptive-Prior ProbDD shrinker with optional Causal Cone Trace Slicing.
///
/// When `causal_cone_fault_indices` is provided (e.g., extracted from [`extract_causal_cone`]),
/// faults outside the causal cone receive $\sigma_{\text{out}} = \min(0.01, 0.5 / n)$ so ProbDD
/// discards massive swaths of non-causal noise in 1–2 evaluations while focusing search on
/// in-cone faults ($\sigma_{\text{in}} = \min(0.25, 2.5 / |C|)$).
#[allow(clippy::too_many_arguments)]
pub fn shrink_fault_tape_with_causal_cone<N, F>(
    cluster_factory: F,
    full_tape: &[ScheduledFault],
    branch_chain: &[BranchStep],
    causal_cone_fault_indices: Option<&BTreeSet<usize>>,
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
    let auto_extract_cone = causal_cone_fault_indices.is_none()
        && !full_tape.is_empty()
        && algorithm == ShrinkAlgorithm::ProbDd;
    let mut baseline_trace_v2: Vec<TraceEntryV2> = Vec::new();
    if auto_extract_cone {
        cluster.enable_trace_recording(true);
    }
    let mut checkpoints: BTreeMap<u64, SnapshotId> = BTreeMap::new();
    if auto_extract_cone {
        baseline_trace_v2.append(&mut cluster.trace_entries_v2);
        cluster.trace_entries.clear();
    }
    cluster.configure_urw_horizon(max_steps);
    let (s0, _) = cluster.snapshot(None)?;
    checkpoints.insert(0, s0);

    let mut baseline_violation: Option<InvariantViolation> = None;
    let mut fail_step = max_steps;
    let mut branch_cursor = 0usize;
    for step in 0..max_steps {
        if cfg.snap_interval > 0 && step > 0 && step % cfg.snap_interval == 0 {
            if auto_extract_cone {
                // Drain recorded trace entries into the local baseline buffer before snapshotting
                // so cached CoW checkpoints never clone growing trace vectors.
                baseline_trace_v2.append(&mut cluster.trace_entries_v2);
                cluster.trace_entries.clear();
            }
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
    let mut baseline_fault_seqs: BTreeMap<u64, usize> = BTreeMap::new();
    if auto_extract_cone {
        baseline_trace_v2.append(&mut cluster.trace_entries_v2);
        baseline_fault_seqs = std::mem::take(&mut cluster.replayed_fault_seqs);
        cluster.trace_entries.clear();
        cluster.enable_trace_recording(false);
    }

    // If plain `Replay` did not reproduce the violation, retry baseline with `ReplayAnchored`
    // and preserve that mode across every shrink candidate evaluation.
    let mut use_anchored = false;
    let mut anchored_fail_cursor = 0usize;
    let mut anchored_checkpoint_cursors: BTreeMap<u64, usize> = BTreeMap::new();
    if baseline_violation.is_none()
        && let Ok(mut anchored_cluster) =
            cluster_factory(FaultTapeMode::ReplayAnchored(full_tape.to_vec()))
    {
        let mut anchored_trace_v2: Vec<TraceEntryV2> = Vec::new();
        if auto_extract_cone {
            anchored_cluster.enable_trace_recording(true);
            anchored_trace_v2.append(&mut anchored_cluster.trace_entries_v2);
            anchored_cluster.trace_entries.clear();
        }
        let mut anchored_ckpts: BTreeMap<u64, SnapshotId> = BTreeMap::new();
        let mut anchored_cursors: BTreeMap<u64, usize> = BTreeMap::new();
        anchored_cluster.configure_urw_horizon(max_steps);
        let (as0, _) = anchored_cluster.snapshot(None)?;
        anchored_ckpts.insert(0, as0);
        anchored_cursors.insert(0, anchored_cluster.replay_cursor);
        let mut anchored_branch_cursor = 0usize;
        let mut anchored_fail_step = max_steps;
        let mut run_anchored_fail_cursor = 0usize;
        let mut anchored_viol: Option<InvariantViolation> = None;
        for step in 0..max_steps {
            if cfg.snap_interval > 0 && step > 0 && step % cfg.snap_interval == 0 {
                if auto_extract_cone {
                    anchored_trace_v2.append(&mut anchored_cluster.trace_entries_v2);
                    anchored_cluster.trace_entries.clear();
                }
                let (sid, _) = anchored_cluster.snapshot(None)?;
                anchored_ckpts.insert(step, sid);
                anchored_cursors.insert(step, anchored_cluster.replay_cursor);
            }
            while anchored_branch_cursor < branch_chain.len()
                && branch_chain[anchored_branch_cursor].at_step <= step
            {
                let st = &branch_chain[anchored_branch_cursor];
                anchored_cluster.apply_branch_replay(st.branch_seed, st.chaos.clone());
                anchored_branch_cursor += 1;
            }
            if !anchored_cluster.step_once()? {
                break;
            }
            if let Some(v) = anchored_cluster
                .violations
                .iter()
                .find(|v| v.kind == target_kind)
            {
                anchored_viol = Some(v.clone());
                anchored_fail_step = step + 1;
                run_anchored_fail_cursor = anchored_cluster.replay_cursor;
                break;
            }
        }
        let mut anchored_fault_seqs: BTreeMap<u64, usize> = BTreeMap::new();
        if auto_extract_cone {
            anchored_trace_v2.append(&mut anchored_cluster.trace_entries_v2);
            anchored_fault_seqs = std::mem::take(&mut anchored_cluster.replayed_fault_seqs);
            anchored_cluster.trace_entries.clear();
            anchored_cluster.enable_trace_recording(false);
        }
        if anchored_viol.is_some() {
            cluster = anchored_cluster;
            checkpoints = anchored_ckpts;
            anchored_checkpoint_cursors = anchored_cursors;
            baseline_trace_v2 = anchored_trace_v2;
            baseline_fault_seqs = anchored_fault_seqs;
            baseline_violation = anchored_viol;
            fail_step = anchored_fail_step;
            anchored_fail_cursor = run_anchored_fail_cursor;
            use_anchored = true;
        }
    }

    let saved_baseline_violation = baseline_violation.ok_or_else(|| {
        DetError::Simulation(format!(
            "baseline fault tape did not reproduce violation `{target_kind}`"
        ))
    })?;
    let mut best_violation = saved_baseline_violation.clone();

    let target_sig = FailureSignature::from_violation(&best_violation);

    // Capture the exact normalized tape executed during the baseline run so both CoW checkpoint
    // divergence checks and collision-free `replayed_fault_seqs` indices match 1:1.
    let exec_base_tape: Vec<ScheduledFault> = match &cluster.fault_mode {
        FaultTapeMode::Replay(t) | FaultTapeMode::ReplayAnchored(t) => t.clone(),
        FaultTapeMode::Record => full_tape.to_vec(),
    };

    // Phase 1: Prefix truncation (drop faults never enqueued before the failure),
    // preserving original index mapping. Under `ReplayAnchored`, gate on the exact
    // `anchored_fail_cursor` (or max enqueued `deliver_at` when indexing `full_tape`) so
    // non-FIFO window scheduling where `cluster.now` lags behind an executed fault's
    // `deliver_at` can never drop a causal fault.
    let using_full_tape = causal_cone_fault_indices.is_some();
    let source_tape: &[ScheduledFault] = if using_full_tape {
        full_tape
    } else {
        &exec_base_tape
    };
    let max_enqueued_anchored_time = if use_anchored {
        exec_base_tape
            .iter()
            .take(anchored_fail_cursor)
            .map(|f| f.deliver_at)
            .max()
    } else {
        None
    };
    let mut kept_orig_indices: Vec<usize> = Vec::new();
    let mut current: Vec<ScheduledFault> = Vec::new();
    for (orig_idx, f) in source_tape.iter().enumerate() {
        let keep = if use_anchored {
            if using_full_tape {
                max_enqueued_anchored_time.is_some_and(|max_t| f.deliver_at <= max_t)
            } else {
                orig_idx < anchored_fail_cursor
            }
        } else {
            f.trigger_step <= fail_step
        };
        if keep {
            kept_orig_indices.push(orig_idx);
            current.push(f.clone());
        }
    }
    let mapped_cone: BTreeSet<usize> = match causal_cone_fault_indices {
        Some(orig_cone) => kept_orig_indices
            .iter()
            .enumerate()
            .filter_map(|(new_i, orig_i)| orig_cone.contains(orig_i).then_some(new_i))
            .collect(),
        None if auto_extract_cone => {
            let failure_seq = if baseline_trace_v2
                .iter()
                .any(|ev| ev.seq_id() == best_violation.seq_id.0)
            {
                best_violation.seq_id.0
            } else {
                baseline_trace_v2
                    .iter()
                    .rev()
                    .find(|ev| matches!(ev.kind(), trace_kind::VIOLATION | trace_kind::GUEST_TRAP))
                    .map(|ev| ev.seq_id())
                    .unwrap_or(best_violation.seq_id.0)
            };
            let seq_cone = extract_causal_cone(&baseline_trace_v2, failure_seq);
            let in_cone_tape_indices: BTreeSet<usize> = seq_cone
                .iter()
                .filter_map(|seq| baseline_fault_seqs.get(seq).copied())
                .collect();
            kept_orig_indices
                .iter()
                .enumerate()
                .filter_map(|(new_i, orig_i)| {
                    in_cone_tape_indices.contains(orig_i).then_some(new_i)
                })
                .collect()
        }
        None => BTreeSet::new(),
    };

    let mut state = ShrinkEvalState {
        evals: 0,
        steps_skipped_via_snap: 0,
        step_limit: fail_step.saturating_add(cfg.step_slack).min(max_steps),
        use_anchored,
        anchored_checkpoint_cursors,
    };

    // First test empty tape (0 faults) in case the bug triggers without any injected faults.
    if !current.is_empty()
        && state.evals < cfg.max_evals
        && let Some(v) = eval_candidate(
            &[],
            &exec_base_tape,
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
            replay_anchored: use_anchored,
        });
    }

    // Track elements already proven essential (`p == 1.0`) so we don't re-test them redundantly.
    let mut proven_essential: Vec<bool> = vec![false; current.len()];

    // Phase 2: Adaptive-Prior Exact ProbDD (ESEC/FSE '21) or Zeller ddmin reduction loop.
    match algorithm {
        ShrinkAlgorithm::ProbDd => {
            let mut probs: Vec<f64> = compute_adaptive_probdd_priors(current.len(), &mapped_cone);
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
                    if prod < 1e-12 {
                        break;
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
                    &exec_base_tape,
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
                    for p in &mut probs {
                        if *p >= 1.0 {
                            *p = 0.95;
                        }
                    }
                    // Clear `proven_essential` whenever `current` shrinks so non-monotone tapes
                    // re-check earlier elements in the final 1-minimal sweep.
                    proven_essential = vec![false; current.len()];
                    best_violation = v;
                } else if best_k == 1 {
                    probs[order[0]] = 1.0;
                    proven_essential[order[0]] = true;
                } else {
                    // Only single-element removals (`best_k == 1`) prove an element essential;
                    // clamping a multi-element batch probability to 1.0 must NOT skip the final
                    // 1-minimal sweep or 1-minimality is violated.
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
                let mut reduced_subset = false;
                let mut reduced_complement = false;
                // Zeller ddmin Phase 1: test subsets `current[start..end]` (O(log N) leap when
                // the failing fault cluster fits inside a single chunk).
                for i in 0..n {
                    if state.evals >= cfg.max_evals {
                        break;
                    }
                    let start = i * chunk_size;
                    if start >= current.len() {
                        break;
                    }
                    let end = (start + chunk_size).min(current.len());
                    let cand = current[start..end].to_vec();
                    if cand.len() == current.len() {
                        continue;
                    }
                    if let Some(v) = eval_candidate(
                        &cand,
                        &exec_base_tape,
                        branch_chain,
                        &target_sig,
                        &mut cluster,
                        &checkpoints,
                        &mut state,
                    )? {
                        current = cand;
                        proven_essential = vec![false; current.len()];
                        best_violation = v;
                        reduced_subset = true;
                        break;
                    } else if cand.len() + 1 == current.len() {
                        // A subset missing exactly 1 element is a singleton complement.
                        let omitted = if start == 0 { end } else { 0 };
                        proven_essential[omitted] = true;
                    }
                }
                if reduced_subset {
                    n = 2;
                    continue;
                }
                // Zeller ddmin Phase 2: test complements `current[..start] ++ current[end..]`.
                // When `n == 2`, the complement of chunk 0 IS chunk 1 (already tested in Phase 1).
                if n > 2 {
                    for i in 0..n {
                        if state.evals >= cfg.max_evals {
                            break;
                        }
                        let start = i * chunk_size;
                        if start >= current.len() {
                            break;
                        }
                        let end = (start + chunk_size).min(current.len());
                        if end - start == 1 && proven_essential[start] {
                            continue;
                        }
                        let mut cand = Vec::with_capacity(current.len() - (end - start));
                        cand.extend_from_slice(&current[..start]);
                        cand.extend_from_slice(&current[end..]);

                        if let Some(v) = eval_candidate(
                            &cand,
                            &exec_base_tape,
                            branch_chain,
                            &target_sig,
                            &mut cluster,
                            &checkpoints,
                            &mut state,
                        )? {
                            current = cand;
                            proven_essential = vec![false; current.len()];
                            best_violation = v;
                            reduced_complement = true;
                            break;
                        } else if end - start == 1 {
                            proven_essential[start] = true;
                        }
                    }
                }
                if reduced_complement {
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

    // Single-element 1-minimal removal pass: restart from index 0 whenever an element is
    // removed because removing a later element can make an earlier element newly redundant.
    let mut i = 0;
    while i < current.len() && state.evals < cfg.max_evals {
        if proven_essential[i] {
            i += 1;
            continue;
        }
        let mut cand = Vec::with_capacity(current.len() - 1);
        cand.extend_from_slice(&current[..i]);
        cand.extend_from_slice(&current[i + 1..]);
        if let Some(v) = eval_candidate(
            &cand,
            &exec_base_tape,
            branch_chain,
            &target_sig,
            &mut cluster,
            &checkpoints,
            &mut state,
        )? {
            current = cand;
            proven_essential = vec![false; current.len()];
            best_violation = v;
            i = 0;
        } else {
            proven_essential[i] = true;
            i += 1;
        }
    }

    // Phase 3: Binary-search parameter minimization (shrink CrashNode restart_delay_ms).
    let mut delay_reduced = false;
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
                &exec_base_tape,
                branch_chain,
                &target_sig,
                &mut cluster,
                &checkpoints,
                &mut state,
            )? {
                current = cand;
                best_violation = v;
                hi = mid;
                delay_reduced = true;
            } else {
                lo = mid + 1;
            }
        }
    }

    // Re-run 1-minimal single-element sweep if Phase 3 reduced any restart_delay_ms, since
    // shortening a restart delay can render a previously essential fault newly redundant.
    if delay_reduced {
        proven_essential = vec![false; current.len()];
        let mut i = 0;
        while i < current.len() && state.evals < cfg.max_evals {
            if proven_essential[i] {
                i += 1;
                continue;
            }
            let mut cand = Vec::with_capacity(current.len() - 1);
            cand.extend_from_slice(&current[..i]);
            cand.extend_from_slice(&current[i + 1..]);
            if let Some(v) = eval_candidate(
                &cand,
                &exec_base_tape,
                branch_chain,
                &target_sig,
                &mut cluster,
                &checkpoints,
                &mut state,
            )? {
                current = cand;
                proven_essential = vec![false; current.len()];
                best_violation = v;
                i = 0;
            } else {
                proven_essential[i] = true;
                i += 1;
            }
        }
    }

    // Final cold-replay verification from step 0 so the returned minimal tape is guaranteed
    // to reproduce cleanly without relying on baseline CoW snapshots.
    let mut cold_ok = false;
    let mut replay_anchored = false;
    if let Ok(mut cold) = cluster_factory(FaultTapeMode::Replay(current.clone())) {
        cold.configure_urw_horizon(max_steps);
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
            if let Some(v) = cold.violations.iter().find(|v| target_sig.matches(v)) {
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
        anchored.configure_urw_horizon(max_steps);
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
            if let Some(v) = anchored.violations.iter().find(|v| target_sig.matches(v)) {
                hit = Some(v.clone());
                break;
            }
        }
        if let Some(v) = hit {
            best_violation = v;
            cold_ok = true;
            replay_anchored = true;
        }
    }
    if !cold_ok {
        current = if use_anchored {
            full_tape.to_vec()
        } else {
            full_tape
                .iter()
                .filter(|f| f.trigger_step <= fail_step)
                .cloned()
                .collect()
        };
        best_violation = saved_baseline_violation;
        replay_anchored = use_anchored;
    }

    Ok(ShrinkResult {
        original_faults,
        minimal_faults: current,
        evals: state.evals,
        snapshots_cached: checkpoints.len(),
        steps_skipped_via_snap: state.steps_skipped_via_snap,
        reproduced_violation: best_violation,
        replay_anchored,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_sim::{ChaosConfig, FaultOp, HostOutbox, NetMessage};
    use detwasm_snap::{NodeSnapshot, PageTree};
    use detwasm_types::{DetRng, DetVal, IncarnationId, NodeId, Seed64, SimTimeNs, StepOutcome};
    use std::sync::Arc;

    struct DualTriggerNode {
        id: NodeId,
        inc: IncarnationId,
        rng: DetRng,
    }

    impl SimNode for DualTriggerNode {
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
            // Trigger bug iff Node(0) crashed at least once AND we reached inc >= 2 on Node(0).
            if self.id == NodeId(0) && self.inc.0 >= 2 {
                out.commits.push((20, 7, 1));
                out.commits.push((10, 7, 2));
            }
            Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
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
            let tree = PageTree::empty(4096);
            let mut globals = BTreeMap::new();
            globals.insert("inc".into(), DetVal::I64(self.inc.0 as i64));
            let tables = BTreeMap::new();
            let rng = self.rng.snapshot();
            let state_hash =
                NodeSnapshot::compute_hash(self.id, self.inc, &tree, &globals, &tables, &rng);
            Ok((
                NodeSnapshot {
                    node_id: self.id,
                    incarnation: self.inc,
                    rng,
                    memory: tree,
                    globals: Arc::new(globals),
                    tables: Arc::new(tables),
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
    fn causal_cone_walks_parent_seq_id_and_adaptive_priors_outperform_ddmin_by_5x() {
        // 1. Verify TraceEntryV2 backward causal cone extraction.
        let mk = |seq: u64, parent: u64| {
            TraceEntryV2::new(seq, parent, seq * 10, 0, 0, 1, 1, 0, 0, [0; 16])
        };
        let trace = vec![mk(1, 0), mk(2, 1), mk(3, 0), mk(4, 2), mk(5, 3), mk(6, 4)];
        let cone = extract_causal_cone(&trace, 6);
        assert_eq!(cone, BTreeSet::from([1, 2, 4, 6]));

        // 2. Construct a 240-fault tape with 238 noise faults on Node(1) and 2 essential crashes on Node(0).
        let mut tape = Vec::with_capacity(240);
        let mut cone_indices = BTreeSet::new();
        for i in 0..240usize {
            let step = (i as u64) + 1;
            let is_essential = i == 73 || i == 191;
            if is_essential || i == 74 || i == 192 {
                cone_indices.insert(i);
            }
            tape.push(ScheduledFault {
                trigger_step: step,
                deliver_at: SimTimeNs::from_ms(step),
                target: if is_essential { NodeId(0) } else { NodeId(1) },
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            });
        }

        let factory = |mode: FaultTapeMode| {
            let seed = Seed64(42);
            let nodes = vec![
                DualTriggerNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(0), IncarnationId(0)),
                },
                DualTriggerNode {
                    id: NodeId(1),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(1), IncarnationId(0)),
                },
            ];
            let chaos = ChaosConfig {
                drop_prob_ppm: 0,
                partition_prob_ppm: 0,
                crash_prob_ppm: 0,
                ..ChaosConfig::default()
            };
            SimCluster::with_fault_mode(seed, nodes, chaos, 1, mode)
        };

        let cfg = ShrinkConfig {
            snap_interval: 16,
            max_evals: 500,
            step_slack: 16,
        };
        let probdd = shrink_fault_tape_with_causal_cone(
            factory,
            &tape,
            &[],
            Some(&cone_indices),
            "STALE_LEADER_SPLIT_BRAIN",
            320,
            &cfg,
            ShrinkAlgorithm::ProbDd,
        )
        .expect("probdd");
        let ddmin = shrink_fault_tape_with_algorithm(
            factory,
            &tape,
            "STALE_LEADER_SPLIT_BRAIN",
            320,
            &cfg,
            ShrinkAlgorithm::Ddmin,
        )
        .expect("ddmin");

        assert_eq!(probdd.minimal_faults.len(), 2);
        assert_eq!(ddmin.minimal_faults.len(), 2);
        assert!(
            ddmin.evals >= probdd.evals * 5,
            "Adaptive-Prior ProbDD must use >= 5x fewer evaluations than ddmin (probdd={}, ddmin={})",
            probdd.evals,
            ddmin.evals
        );
    }

    #[test]
    fn extract_causal_cone_resists_self_loops_and_follows_cross_node_causality() {
        // Duplicate self-loop entry on seq 4 must NOT clobber its real parent (seq 2),
        // and cross-node receive on Node(1) must pull in BOTH Node(0)'s send and Node(1)'s prior fault.
        let ev = |seq: u64, parent: u64, node: u32, kind: u16| {
            TraceEntryV2::new(seq, parent, seq * 10, 0, node, 1, kind, 0, 0, [0; 16])
        };
        let trace = vec![
            ev(1, 0, 0, trace_kind::NODE_CRASH),
            ev(2, 1, 0, trace_kind::TICK),
            ev(3, 0, 1, trace_kind::PARTITION_ON),
            ev(4, 2, 1, trace_kind::DELIVER_MSG), // cross-node parent=2 (node 0), local prev=3 (node 1)
            ev(4, 4, 1, trace_kind::VIOLATION),   // adversarial self-loop duplicate
            ev(5, 0, 2, trace_kind::NODE_CRASH),  // unrelated node 2 noise
            ev(6, 4, 1, trace_kind::VIOLATION),
        ];
        let cone = extract_causal_cone(&trace, 6);
        assert!(cone.contains(&6));
        assert!(cone.contains(&4));
        assert!(cone.contains(&2));
        assert!(cone.contains(&1));
        assert!(cone.contains(&3));
        assert!(
            !cone.contains(&5),
            "unrelated node 2 event must stay outside cone"
        );
    }

    struct CrossNodeCausalNode {
        id: NodeId,
        inc: IncarnationId,
        rng: DetRng,
        sent_after_crash: bool,
    }

    impl SimNode for CrossNodeCausalNode {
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
            // After Node(0) crashes at least once, send a triggering message to Node(1).
            if self.id == NodeId(0) && self.inc.0 >= 1 && !self.sent_after_crash {
                self.sent_after_crash = true;
                out.sent_msgs.push(NetMessage {
                    src: NodeId(0),
                    dst: NodeId(1),
                    msg_type: 99,
                    term: 1,
                    key: 7,
                    val: 1,
                });
            }
            Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
        }
        fn call_msg(
            &mut self,
            _now: SimTimeNs,
            msg: &NetMessage,
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
            let mut out = HostOutbox::default();
            if self.id == NodeId(1) && msg.msg_type == 99 {
                out.commits.push((20, 7, 1));
                out.commits.push((10, 7, 2));
            }
            Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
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
            self.sent_after_crash = false;
            Ok(())
        }
        fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
            let tree = PageTree::empty(4096);
            let mut globals = BTreeMap::new();
            globals.insert("inc".into(), DetVal::I64(self.inc.0 as i64));
            globals.insert("sent".into(), DetVal::I32(i32::from(self.sent_after_crash)));
            let tables = BTreeMap::new();
            let rng = self.rng.snapshot();
            let state_hash =
                NodeSnapshot::compute_hash(self.id, self.inc, &tree, &globals, &tables, &rng);
            Ok((
                NodeSnapshot {
                    node_id: self.id,
                    incarnation: self.inc,
                    rng,
                    memory: tree,
                    globals: Arc::new(globals),
                    tables: Arc::new(tables),
                    fault_rng: None,
                    state_hash,
                },
                0,
            ))
        }
        fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
            self.inc = snap.incarnation;
            self.rng = DetRng::restore(&snap.rng);
            self.sent_after_crash = matches!(snap.globals.get("sent"), Some(DetVal::I32(1)));
            Ok(0)
        }
    }

    #[test]
    fn auto_extract_cone_end_to_end_traces_cross_node_violation_and_shrinks() {
        let mut tape = Vec::new();
        for i in 1..=20u64 {
            let target = if i == 6 { NodeId(0) } else { NodeId(2) };
            tape.push(ScheduledFault {
                trigger_step: i,
                deliver_at: SimTimeNs::from_ms(i * 10),
                target,
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            });
        }

        let factory = |mode: FaultTapeMode| {
            let seed = Seed64(77);
            let nodes = (0..3u32)
                .map(|i| CrossNodeCausalNode {
                    id: NodeId(i),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(i), IncarnationId(0)),
                    sent_after_crash: false,
                })
                .collect();
            let chaos = ChaosConfig {
                drop_prob_ppm: 0,
                partition_prob_ppm: 0,
                crash_prob_ppm: 0,
                ..ChaosConfig::default()
            };
            SimCluster::with_fault_mode(seed, nodes, chaos, 1, mode)
        };

        // First verify directly that SimCluster's TraceEntryV2 cone for the cross-node violation
        // has >1 elements and reaches back to Node(0)'s crash fault.
        let mut probe = factory(FaultTapeMode::Replay(tape.clone())).unwrap();
        probe.enable_trace_recording(true);
        let mut v_seq = 0u64;
        for _ in 0..80 {
            if !probe.step_once().unwrap() {
                break;
            }
            if let Some(v) = probe.violations.first() {
                v_seq = v.seq_id.0;
                break;
            }
        }
        assert!(v_seq > 0);
        let cone = extract_causal_cone(&probe.trace_entries_v2, v_seq);
        assert!(
            cone.len() > 2,
            "causal cone must not collapse to 1 element, got {cone:?}"
        );
        let hit_node0_crash = probe.trace_entries_v2.iter().any(|ev| {
            cone.contains(&ev.seq_id()) && ev.node_id() == 0 && ev.kind() == trace_kind::NODE_CRASH
        });
        assert!(
            hit_node0_crash,
            "cross-node causal cone must include Node(0)'s crash causing Node(1)'s violation"
        );

        // Now run automatic ProbDD shrinking (causal_cone_fault_indices == None -> auto_extract_cone).
        let cfg = ShrinkConfig {
            snap_interval: 4,
            max_evals: 200,
            step_slack: 20,
        };
        let res = shrink_fault_tape(factory, &tape, "STALE_LEADER_SPLIT_BRAIN", 100, &cfg).unwrap();
        assert_eq!(res.minimal_faults.len(), 1);
        assert_eq!(res.minimal_faults[0].target, NodeId(0));
    }

    /// Non-monotone single-node test actor for Defect 5:
    /// Tracks which of 3 timed crashes (`f0` at step<=2, `f1` at step<=5, `f2` at step>5) fired.
    /// Triggers `monotonic_commit` at tick 10 iff `(f0 && f2) || (f1 && !f2)`.
    struct NonMonotoneCrashNode {
        id: NodeId,
        inc: IncarnationId,
        rng: DetRng,
        ticks: u64,
        flags: u8,
    }

    impl SimNode for NonMonotoneCrashNode {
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
            now: SimTimeNs,
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
            self.ticks = now.0;
            let mut out = HostOutbox::default();
            if now.0 >= 500_000_000 {
                let f0 = (self.flags & 1) != 0;
                let f1 = (self.flags & 2) != 0;
                let f2 = (self.flags & 4) != 0;
                if (f0 && f2) || (f1 && !f2) {
                    out.commits.push((20, 7, 1));
                    out.commits.push((10, 7, 2));
                }
            }
            Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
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
            if self.ticks < 150_000_000 {
                self.flags |= 1;
            } else if self.ticks < 300_000_000 {
                self.flags |= 2;
            } else {
                self.flags |= 4;
            }
            Ok(())
        }
        fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
            let tree = PageTree::empty(4096);
            let mut globals = BTreeMap::new();
            globals.insert("ticks".into(), DetVal::I64(self.ticks as i64));
            globals.insert("flags".into(), DetVal::I64(i64::from(self.flags)));
            let tables = BTreeMap::new();
            let rng = self.rng.snapshot();
            let state_hash =
                NodeSnapshot::compute_hash(self.id, self.inc, &tree, &globals, &tables, &rng);
            Ok((
                NodeSnapshot {
                    node_id: self.id,
                    incarnation: self.inc,
                    rng,
                    memory: tree,
                    globals: Arc::new(globals),
                    tables: Arc::new(tables),
                    fault_rng: None,
                    state_hash,
                },
                0,
            ))
        }
        fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
            self.inc = snap.incarnation;
            self.rng = DetRng::restore(&snap.rng);
            if let Some(DetVal::I64(t)) = snap.globals.get("ticks") {
                self.ticks = *t as u64;
            }
            if let Some(DetVal::I64(f)) = snap.globals.get("flags") {
                self.flags = *f as u8;
            }
            Ok(0)
        }
    }

    #[test]
    fn probdd_clears_proven_essential_after_drop_for_non_monotone_1_minimality() {
        let tape = vec![
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(10),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
            ScheduledFault {
                trigger_step: 2,
                deliver_at: SimTimeNs::from_ms(200),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
            ScheduledFault {
                trigger_step: 3,
                deliver_at: SimTimeNs::from_ms(350),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
        ];
        // Put F1 and F2 in causal cone so ProbDD tests dropping F0 first (fails while F2 is
        // present -> sets proven_essential[0] = true), then drops F2 (succeeds via F1 && !F2).
        // Clearing proven_essential on drop allows the 1-minimal sweep to drop F0 -> [F1].
        let cone: BTreeSet<usize> = [1, 2].into_iter().collect();
        let cfg = ShrinkConfig {
            max_evals: 64,
            snap_interval: 100,
            step_slack: 20,
        };
        let res = shrink_fault_tape_with_causal_cone(
            |mode| {
                let node = NonMonotoneCrashNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: Seed64(7).derive_node_rng(NodeId(0), IncarnationId(0)),
                    ticks: 0,
                    flags: 0,
                };
                SimCluster::with_fault_mode(
                    Seed64(7),
                    vec![node],
                    ChaosConfig {
                        drop_prob_ppm: 0,
                        partition_prob_ppm: 0,
                        crash_prob_ppm: 0,
                        ..ChaosConfig::default()
                    },
                    0,
                    mode,
                )
            },
            &tape,
            &[],
            Some(&cone),
            "STALE_LEADER_SPLIT_BRAIN",
            80,
            &cfg,
            ShrinkAlgorithm::ProbDd,
        )
        .unwrap();
        assert_eq!(
            res.minimal_faults.len(),
            1,
            "ProbDD must achieve 1-minimality on non-monotone tape (only F1 needed), got {:?}",
            res.minimal_faults
        );
        assert_eq!(res.minimal_faults[0].deliver_at, SimTimeNs::from_ms(200));
    }

    #[test]
    fn cold_replay_failure_restores_baseline_violation_alongside_current() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ColdRevertNode {
            id: NodeId,
            inc: IncarnationId,
            rng: DetRng,
        }
        impl SimNode for ColdRevertNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(
                &mut self,
                _num_nodes: u32,
                _bug_mode: i32,
            ) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                now: SimTimeNs,
                _fuel: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                let mut out = HostOutbox::default();
                if now.0 >= 300_000_000 {
                    if self.inc.0 >= 2 {
                        out.commits.push((20, 7, 1));
                        out.commits.push((10, 7, 2));
                    } else if self.inc.0 == 1 {
                        out.commits.push((30, 7, 1));
                        out.commits.push((15, 7, 2));
                    }
                }
                Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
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
                let tree = PageTree::empty(4096);
                let mut globals = BTreeMap::new();
                globals.insert("inc".into(), DetVal::I64(self.inc.0 as i64));
                let tables = BTreeMap::new();
                let rng = self.rng.snapshot();
                let state_hash =
                    NodeSnapshot::compute_hash(self.id, self.inc, &tree, &globals, &tables, &rng);
                Ok((
                    NodeSnapshot {
                        node_id: self.id,
                        incarnation: self.inc,
                        rng,
                        memory: tree,
                        globals: Arc::new(globals),
                        tables: Arc::new(tables),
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

        let tape = vec![
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(1),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
            ScheduledFault {
                trigger_step: 5,
                deliver_at: SimTimeNs::from_ms(5),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
        ];

        let calls = Arc::new(AtomicUsize::new(0));
        let calls_ref = calls.clone();
        let res = shrink_fault_tape_with_causal_cone(
            move |mode| {
                // First call creates baseline cluster; subsequent cold-replay calls fail -> !cold_ok.
                if calls_ref.fetch_add(1, Ordering::SeqCst) > 0 {
                    return Err(DetError::Simulation("forced cold replay failure".into()));
                }
                let node = ColdRevertNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: Seed64(11).derive_node_rng(NodeId(0), IncarnationId(0)),
                };
                SimCluster::with_fault_mode(
                    Seed64(11),
                    vec![node],
                    ChaosConfig {
                        drop_prob_ppm: 0,
                        partition_prob_ppm: 0,
                        crash_prob_ppm: 0,
                        ..ChaosConfig::default()
                    },
                    0,
                    mode,
                )
            },
            &tape,
            &[],
            None,
            "STALE_LEADER_SPLIT_BRAIN",
            80,
            &ShrinkConfig::default(),
            ShrinkAlgorithm::ProbDd,
        )
        .unwrap();
        assert_eq!(
            res.minimal_faults.len(),
            2,
            "must revert current to baseline tape"
        );
        assert!(
            res.reproduced_violation.message.contains("10")
                && res.reproduced_violation.message.contains("20"),
            "must revert best_violation alongside current when !cold_ok, got {:?}",
            res.reproduced_violation.message
        );
    }

    #[test]
    fn ddmin_skips_n2_complement_duplicates_and_marks_singleton_essentials() {
        // DualTriggerNode requires 2 crashes on Node(0) (inc >= 2).
        // With 2 essential faults, ddmin must run:
        //   1 eval (empty tape) + 2 evals (n=2 Phase 1 subsets, which are singleton complements
        //   marking both proven_essential) + 0 evals (Phase 2 skipped at n==2)
        //   + 0 evals (final 1-minimal sweep skips both proven_essential elements) = 3 evals!
        let tape = vec![
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(1),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
            ScheduledFault {
                trigger_step: 5,
                deliver_at: SimTimeNs::from_ms(5),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
        ];
        let res = shrink_fault_tape_with_causal_cone(
            |mode| {
                let node = DualTriggerNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: Seed64(13).derive_node_rng(NodeId(0), IncarnationId(0)),
                };
                SimCluster::with_fault_mode(
                    Seed64(13),
                    vec![node],
                    ChaosConfig {
                        drop_prob_ppm: 0,
                        partition_prob_ppm: 0,
                        crash_prob_ppm: 0,
                        ..ChaosConfig::default()
                    },
                    0,
                    mode,
                )
            },
            &tape,
            &[],
            None,
            "STALE_LEADER_SPLIT_BRAIN",
            80,
            &ShrinkConfig::default(),
            ShrinkAlgorithm::Ddmin,
        )
        .unwrap();
        assert_eq!(res.minimal_faults.len(), 2);
        assert_eq!(
            res.evals, 3,
            "ddmin on 2 essential faults must perform exactly 3 evals (no n==2 complement or sweep duplicates), got {}",
            res.evals
        );
    }

    #[test]
    fn phase3_delay_reduction_reruns_1_minimal_sweep_to_drop_newly_redundant_fault() {
        // Triggers STALE_LEADER_SPLIT_BRAIN iff Node(0) reaches inc >= 2 OR restarts to inc == 1
        // before t = 50ms. With initial tape [Crash(step=1, delay=100ms), Crash(step=10, delay=0ms)],
        // both faults are initially essential (delay=100ms restarts after 50ms). Once Phase 3
        // shrinks the first crash's delay to 0ms, the second crash becomes redundant and MUST be
        // removed by the post-Phase-3 1-minimal sweep.
        struct DelayDependentNode {
            id: NodeId,
            inc: IncarnationId,
            rng: DetRng,
        }

        impl SimNode for DelayDependentNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(
                &mut self,
                _num_nodes: u32,
                _bug_mode: i32,
            ) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                now: SimTimeNs,
                _fuel: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                let mut out = HostOutbox::default();
                if self.id == NodeId(0)
                    && (self.inc.0 >= 2 || (self.inc.0 == 1 && now < SimTimeNs::from_ms(50)))
                {
                    out.commits.push((20, 7, 1));
                    out.commits.push((10, 7, 2));
                }
                Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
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
                let tree = PageTree::empty(4096);
                let mut globals = BTreeMap::new();
                globals.insert("inc".into(), DetVal::I64(self.inc.0 as i64));
                let tables = BTreeMap::new();
                let rng = self.rng.snapshot();
                let state_hash =
                    NodeSnapshot::compute_hash(self.id, self.inc, &tree, &globals, &tables, &rng);
                Ok((
                    NodeSnapshot {
                        node_id: self.id,
                        incarnation: self.inc,
                        rng,
                        memory: tree,
                        globals: Arc::new(globals),
                        tables: Arc::new(tables),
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

        let tape = vec![
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(1),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 100,
                },
            },
            ScheduledFault {
                trigger_step: 10,
                deliver_at: SimTimeNs::from_ms(150),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
        ];

        let res = shrink_fault_tape_with_causal_cone(
            |mode| {
                let node = DelayDependentNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: Seed64(29).derive_node_rng(NodeId(0), IncarnationId(0)),
                };
                SimCluster::with_fault_mode(
                    Seed64(29),
                    vec![node],
                    ChaosConfig {
                        drop_prob_ppm: 0,
                        partition_prob_ppm: 0,
                        crash_prob_ppm: 0,
                        ..ChaosConfig::default()
                    },
                    0,
                    mode,
                )
            },
            &tape,
            &[],
            None,
            "STALE_LEADER_SPLIT_BRAIN",
            80,
            &ShrinkConfig::default(),
            ShrinkAlgorithm::Ddmin,
        )
        .unwrap();

        assert_eq!(
            res.minimal_faults.len(),
            1,
            "second fault became redundant after delay reduction and must be dropped, got {:?}",
            res.minimal_faults
        );
        assert_eq!(
            res.minimal_faults[0].op,
            FaultOp::CrashNode {
                restart_delay_ms: 0
            }
        );
    }

    #[test]
    fn shrink_falls_back_to_replay_anchored_and_normalizes_candidates() {
        // All faults carry an unreachable trigger_step so step-based Replay never fires them,
        // forcing baseline and candidate evaluation onto ReplayAnchored (deliver_at order).
        // Deliberately place the redundant Node(1) fault with an earlier deliver_at after
        // the first Node(0) fault to verify per-candidate normalization and step-0 restore.
        let tape = vec![
            ScheduledFault {
                trigger_step: 9999,
                deliver_at: SimTimeNs::from_ms(10),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
            ScheduledFault {
                trigger_step: 9999,
                deliver_at: SimTimeNs::from_ms(5),
                target: NodeId(1),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
            ScheduledFault {
                trigger_step: 9999,
                deliver_at: SimTimeNs::from_ms(20),
                target: NodeId(0),
                op: FaultOp::CrashNode {
                    restart_delay_ms: 0,
                },
            },
        ];

        let res = shrink_fault_tape_with_causal_cone(
            |mode| {
                let nodes = vec![
                    DualTriggerNode {
                        id: NodeId(0),
                        inc: IncarnationId(0),
                        rng: Seed64(41).derive_node_rng(NodeId(0), IncarnationId(0)),
                    },
                    DualTriggerNode {
                        id: NodeId(1),
                        inc: IncarnationId(0),
                        rng: Seed64(41).derive_node_rng(NodeId(1), IncarnationId(0)),
                    },
                ];
                SimCluster::with_fault_mode(
                    Seed64(41),
                    nodes,
                    ChaosConfig {
                        drop_prob_ppm: 0,
                        partition_prob_ppm: 0,
                        crash_prob_ppm: 0,
                        ..ChaosConfig::default()
                    },
                    0,
                    mode,
                )
            },
            &tape,
            &[],
            None,
            "STALE_LEADER_SPLIT_BRAIN",
            80,
            &ShrinkConfig::default(),
            ShrinkAlgorithm::Ddmin,
        )
        .unwrap();

        assert!(
            res.replay_anchored,
            "shrink result must report replay_anchored=true when ReplayAnchored was required"
        );
        assert_eq!(
            res.minimal_faults.len(),
            2,
            "redundant Node(1) fault must be dropped under ReplayAnchored, got {:?}",
            res.minimal_faults
        );
        assert!(
            res.minimal_faults.iter().all(|f| f.target == NodeId(0)),
            "only Node(0) faults should remain, got {:?}",
            res.minimal_faults
        );
    }
}
