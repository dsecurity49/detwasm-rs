#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Multi-core deterministic swarm fuzzing, snapshot-accelerated `ddmin` fault shrinking,
//! `.dettrace` binary ledger tooling, and formal verification oracles.
//!
//! Key components:
//! - [`run_swarm`]: OS-thread parallel seed exploration with scheduling-deterministic
//!   `stop_on_first` lowest-seed selection.
//! - [`shrink_fault_tape`]: 3-phase Zeller `ddmin` shrinker accelerated by `detwasm-snap`
//!   CoW checkpoints (prefix truncation, 1-minimal fault deletion, and binary-search delay
//!   minimization).
//! - [`ReproArtifact`]: Portable JSON `.detrepro` bundle pinned to the exact guest Wasm
//!   BLAKE3 digest.
//! - [`oracle`]: Porcupine-style linearizability checker and bounded virtual-time liveness oracle.
//! - [`trace`]: 80-byte `.dettrace` binary ledger and zstd payload sidecar I/O.

/// Linearizability and bounded virtual-time liveness oracles.
pub mod multiverse;
pub mod oracle;
/// Native Perfetto `.pftrace` (protobuf + zstd) trace exporter.
pub mod perfetto;
/// Self-contained interactive HTML + SVG deterministic audit report generator.
pub mod report;
/// Binary `.dettrace` ledger I/O, trace diffing, JSON export, and zstd sidecars.
pub mod trace;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use detwasm_sim::{
    ChaosConfig, FaultTapeMode, GuidanceSummary, InvariantViolation, ScheduledFault, SimCluster,
    SimNode, SometimesSummary, SwarmProfile,
};
use detwasm_types::{DetError, PageHash, Seed64, SnapshotId};
use serde::{Deserialize, Serialize};

/// Single deterministic trace-prefix branch step (`fork_branch`) recorded during guided swarm exploration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BranchStep {
    /// Discrete cluster step at which [`SimCluster::fork_branch`] is applied.
    pub at_step: u64,
    /// Fresh deterministic RNG seed injected at this branch point.
    pub branch_seed: Seed64,
    /// Chaos regime applied from `at_step` onward.
    pub chaos: ChaosConfig,
}

/// Portable `.detrepro` artifact for reproducing or shrinking a failing seed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReproArtifact {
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
}

impl ReproArtifact {
    /// Serializes this `.detrepro` artifact as pretty-printed JSON.
    pub fn save(&self, path: &Path) -> Result<(), DetError> {
        let f = File::create(path)?;
        serde_json::to_writer_pretty(f, self)
            .map_err(|e| DetError::Simulation(format!("save repro: {e}")))
    }

    /// Loads and deserializes a `.detrepro` artifact from disk.
    pub fn load(path: &Path) -> Result<Self, DetError> {
        let f = File::open(path)?;
        serde_json::from_reader(f).map_err(|e| DetError::Simulation(format!("load repro: {e}")))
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

/// Configuration for parallel multi-seed swarm exploration via [`run_swarm`].
#[derive(Debug, Clone)]
pub struct SwarmConfig {
    /// Starting seed value (`base_seed + offset` for `offset in 0..total_seeds`).
    pub base_seed: u64,
    /// Total number of consecutive seeds to explore.
    pub total_seeds: u64,
    /// Number of OS worker threads (clamped to `>= 1`).
    pub workers: usize,
    /// Maximum discrete simulation steps executed per seed.
    pub max_steps_per_seed: u64,
    /// When `true`, deterministically stops once the lowest failing seed is confirmed.
    pub stop_on_first: bool,
    /// Reachability property names that must be hit at least once across the swarm.
    pub required_sometimes: Vec<String>,
}

/// Details of a single failing seed discovered during [`run_swarm`].
#[derive(Debug, Clone)]
pub struct SwarmFailure {
    /// Failing seed.
    pub seed: Seed64,
    /// Step count at which the violation was observed.
    pub steps: u64,
    /// First safety violation triggered on this seed.
    pub violation: InvariantViolation,
    /// Full fault tape recorded for subsequent shrinking.
    pub recorded_faults: Vec<ScheduledFault>,
    /// Cluster Merkle root at failure.
    pub merkle_root: PageHash,
    /// Optional per-seed [`ChaosConfig`] override used (e.g., from a VOPR [`SwarmProfile`]).
    pub chaos_used: Option<ChaosConfig>,
    /// Multi-stage prefix branch chain if this failure was reached via guided trace-prefix branching.
    pub branch_chain: Vec<BranchStep>,
}

/// Aggregated outcome of [`run_swarm`].
#[derive(Debug, Clone)]
pub struct SwarmReport {
    /// Total seeds executed across all workers.
    pub seeds_executed: u64,
    /// Failures sorted deterministically by ascending [`Seed64`].
    pub failures: Vec<SwarmFailure>,
    /// Merged reachability counters across all executed seeds.
    pub sometimes: SometimesSummary,
    /// Any `required_sometimes` properties that remained unhit (`0` hits).
    pub missing_sometimes: Vec<String>,
    /// Total unique happens-before causality pairs discovered across all seeds in the swarm.
    pub hb_novelty_edges: usize,
    /// Total unique Wasm bytecode branch edges reached across all seeds (when coverage-instrumented).
    pub total_cov_edges: usize,
}

/// Multi-core parallel swarm runner: each OS worker thread runs an independent single-threaded
/// [`SimCluster`] with zero shared mutable simulation state.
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
    let merged_hb_novelty: Mutex<BTreeSet<(u16, u16, u16, u16)>> = Mutex::new(BTreeSet::new());
    let global_cov: Mutex<BTreeSet<u32>> = Mutex::new(BTreeSet::new());
    let first_err: Mutex<Option<DetError>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local_sometimes = SometimesSummary::default();
                let mut local_hb: BTreeSet<(u16, u16, u16, u16)> = BTreeSet::new();
                let mut local_cov: BTreeSet<u32> = BTreeSet::new();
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
                    local_hb.extend(report.hb_novelty.iter().copied());
                    local_cov.extend(report.cov_edges.iter().copied());
                    if let Some(v) = report.violations.into_iter().next() {
                        local_failures.push(SwarmFailure {
                            seed,
                            steps: report.steps,
                            violation: v,
                            recorded_faults: report.recorded_faults,
                            merkle_root: report.cluster_merkle_root,
                            chaos_used: None,
                            branch_chain: Vec::new(),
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
                merged_hb_novelty.lock().unwrap().extend(local_hb);
                global_cov.lock().unwrap().extend(local_cov);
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
        hb_novelty_edges: merged_hb_novelty.into_inner().unwrap().len(),
        total_cov_edges: global_cov.into_inner().unwrap().len(),
    })
}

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

/// A deterministic trace-prefix recipe stored in the bounded per-assertion champion pool.
///
/// Works identically for both Core Actors and WASI 0.2/0.3 clusters without requiring
/// live async-fiber snapshotting.
#[derive(Debug, Clone)]
pub struct ChampionRecipe {
    /// Guidance assertion ID this recipe leads on.
    pub assertion_id: String,
    /// Canonical scalar guidance score (higher = closer to violation/target).
    pub score: i128,
    /// Original root seed that reached this guidance extremum.
    pub base_seed: Seed64,
    /// Swarm fault regime active during the prefix.
    pub prefix_profile: SwarmProfile,
    /// Discrete step at which the extremum was reached (branching cut point).
    pub prefix_step: u64,
    /// Prior branch steps executed before `prefix_step` (empty for fresh root seeds).
    pub branch_chain: Vec<BranchStep>,
}

/// Configuration for [`run_guided_swarm`] (VOPR Swarm Testing + Antithesis-style Numeric/Boolean
/// Guidance + Bounded Per-Assertion Champion Pool with Quiescent Trace-Prefix Branching).
#[derive(Debug, Clone)]
pub struct GuidedSwarmConfig {
    /// Starting 64-bit seed.
    pub base_seed: u64,
    /// Total exploration runs (split 50% fresh swarm seeds / 50% champion prefix branches once champions exist).
    pub total_runs: u64,
    /// Batch size for canonical deterministic merging across parallel workers.
    pub batch_size: usize,
    /// Parallel worker threads.
    pub workers: usize,
    /// Maximum discrete steps per run.
    pub max_steps_per_run: u64,
    /// Maximum champion recipes retained per assertion ID (`K`, default `2`).
    pub champions_per_assertion: usize,
    /// Stop after the first batch containing a safety violation.
    pub stop_on_first: bool,
    /// Required `sometimes!` properties that must hit at least once across the campaign.
    pub required_sometimes: Vec<String>,
}

impl Default for GuidedSwarmConfig {
    fn default() -> Self {
        Self {
            base_seed: 1,
            total_runs: 64,
            batch_size: 16,
            workers: 4,
            max_steps_per_run: 500,
            champions_per_assertion: 2,
            stop_on_first: true,
            required_sometimes: Vec::new(),
        }
    }
}

/// Summary returned by [`run_guided_swarm`].
#[derive(Debug, Clone)]
pub struct GuidedSwarmReport {
    /// Total runs executed (fresh swarm + prefix branches).
    pub runs_executed: u64,
    /// Number of runs executed via trace-prefix branching from a guidance champion.
    pub prefix_branches_executed: u64,
    /// Failures discovered, sorted deterministically by run index.
    pub failures: Vec<SwarmFailure>,
    /// Merged `sometimes!` reachability counters.
    pub sometimes: SometimesSummary,
    /// Required `sometimes!` properties with zero hits.
    pub missing_sometimes: Vec<String>,
    /// Merged monotonic guidance extrema per assertion ID.
    pub guidance: GuidanceSummary,
    /// Distinct happens-before novelty pairs across all runs.
    pub total_hb_novelty: usize,
    /// Distinct Wasm bytecode branch edges reached across all runs (when coverage-instrumented).
    pub total_cov_edges: usize,
    /// Final bounded champion pool snapshots (sorted canonically).
    pub champions: Vec<ChampionRecipe>,
}

/// Runs VOPR-style Swarm Testing fused with Antithesis-grade Numeric/Boolean Guidance
/// and a Bounded Per-Assertion Champion Pool (`K` champions per assertion).
pub fn run_guided_swarm<N, F>(
    cfg: &GuidedSwarmConfig,
    base_chaos: &ChaosConfig,
    cluster_factory: F,
) -> Result<GuidedSwarmReport, DetError>
where
    N: SimNode,
    F: Fn(Seed64, ChaosConfig) -> Result<SimCluster<N>, DetError> + Sync,
{
    #[derive(Clone)]
    enum WorkItem {
        Fresh {
            run_idx: u64,
            seed: Seed64,
            profile: SwarmProfile,
        },
        Branch {
            run_idx: u64,
            champion: ChampionRecipe,
            branch_seed: Seed64,
            suffix_profile: SwarmProfile,
        },
    }

    struct BatchOutcome {
        run_idx: u64,
        root_seed: Seed64,
        root_profile: SwarmProfile,
        branch_chain: Vec<BranchStep>,
        was_branch: bool,
        report: detwasm_sim::RunReport,
    }

    let workers = cfg.workers.max(1);
    let batch_size = cfg.batch_size.max(1) as u64;
    let k_cap = cfg.champions_per_assertion.max(1);

    let mut champions_by_id: BTreeMap<String, Vec<ChampionRecipe>> = BTreeMap::new();
    let mut all_failures: Vec<SwarmFailure> = Vec::new();
    let mut merged_sometimes = SometimesSummary::default();
    let mut merged_guidance = GuidanceSummary::default();
    let mut merged_hb: BTreeSet<(u16, u16, u16, u16)> = BTreeSet::new();
    let mut merged_cov: BTreeSet<u32> = BTreeSet::new();
    let mut runs_executed = 0u64;
    let mut prefix_branches_executed = 0u64;

    let mut cursor = 0u64;
    while cursor < cfg.total_runs {
        let end = (cursor + batch_size).min(cfg.total_runs);
        let mut non_cmplog: Vec<ChampionRecipe> = Vec::new();
        let mut cmplog_champs: Vec<ChampionRecipe> = Vec::new();
        for (aid, v) in &champions_by_id {
            if aid.starts_with("__cmplog") {
                cmplog_champs.extend(v.iter().cloned());
            } else {
                non_cmplog.extend(v.iter().cloned());
            }
        }
        let cmplog_cap = non_cmplog.len().max(k_cap);
        cmplog_champs.truncate(cmplog_cap);
        let mut flat_champions = non_cmplog;
        flat_champions.extend(cmplog_champs);

        let mut batch: Vec<WorkItem> = Vec::with_capacity((end - cursor) as usize);
        for run_idx in cursor..end {
            let seed = Seed64(cfg.base_seed.wrapping_add(run_idx));
            let profile = SwarmProfile::sample(seed, base_chaos);
            let do_branch = !flat_champions.is_empty() && (run_idx % 2 == 1);
            if do_branch {
                let champ = flat_champions[((run_idx / 2) as usize) % flat_champions.len()].clone();
                let branch_seed =
                    Seed64(seed.0.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
                let suffix_profile = SwarmProfile::sample(branch_seed, base_chaos);
                batch.push(WorkItem::Branch {
                    run_idx,
                    champion: champ,
                    branch_seed,
                    suffix_profile,
                });
            } else {
                batch.push(WorkItem::Fresh {
                    run_idx,
                    seed,
                    profile,
                });
            }
        }

        let next_idx = AtomicU64::new(0);
        let outcomes: Mutex<Vec<BatchOutcome>> = Mutex::new(Vec::new());
        let first_err: Mutex<Option<DetError>> = Mutex::new(None);
        let batch_ref = &batch;
        let factory_ref = &cluster_factory;

        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        if first_err.lock().unwrap().is_some() {
                            break;
                        }
                        let pos = next_idx.fetch_add(1, Ordering::Relaxed) as usize;
                        if pos >= batch_ref.len() {
                            break;
                        }
                        let res: Result<BatchOutcome, DetError> = match &batch_ref[pos] {
                            WorkItem::Fresh {
                                run_idx,
                                seed,
                                profile,
                            } => {
                                let chaos = profile.apply(base_chaos);
                                factory_ref(*seed, chaos).and_then(|mut c| {
                                    let rep = c.run(cfg.max_steps_per_run, true)?;
                                    Ok(BatchOutcome {
                                        run_idx: *run_idx,
                                        root_seed: *seed,
                                        root_profile: profile.clone(),
                                        branch_chain: Vec::new(),
                                        was_branch: false,
                                        report: rep,
                                    })
                                })
                            }
                            WorkItem::Branch {
                                run_idx,
                                champion,
                                branch_seed,
                                suffix_profile,
                            } => {
                                let prefix_chaos = champion.prefix_profile.apply(base_chaos);
                                factory_ref(champion.base_seed, prefix_chaos).and_then(|mut c| {
                                    let prefix_steps =
                                        champion.prefix_step.min(cfg.max_steps_per_run);
                                    let mut chain_cursor = 0usize;
                                    while c.steps_executed < prefix_steps {
                                        while chain_cursor < champion.branch_chain.len()
                                            && champion.branch_chain[chain_cursor].at_step
                                                <= c.steps_executed
                                        {
                                            let st = &champion.branch_chain[chain_cursor];
                                            c.fork_branch(st.branch_seed, st.chaos.clone());
                                            chain_cursor += 1;
                                        }
                                        if !c.step_once()? {
                                            break;
                                        }
                                        if !c.violations.is_empty() {
                                            break;
                                        }
                                    }
                                    let mut next_chain: Vec<BranchStep> = champion
                                        .branch_chain
                                        .iter()
                                        .take(chain_cursor)
                                        .cloned()
                                        .collect();
                                    let rem =
                                        cfg.max_steps_per_run.saturating_sub(c.steps_executed);
                                    if c.violations.is_empty() && rem > 0 {
                                        let suffix_chaos = suffix_profile.apply(base_chaos);
                                        next_chain.push(BranchStep {
                                            at_step: c.steps_executed,
                                            branch_seed: *branch_seed,
                                            chaos: suffix_chaos.clone(),
                                        });
                                        c.fork_branch(*branch_seed, suffix_chaos);
                                        let rep = c.run(rem, true)?;
                                        Ok(BatchOutcome {
                                            run_idx: *run_idx,
                                            root_seed: champion.base_seed,
                                            root_profile: champion.prefix_profile.clone(),
                                            branch_chain: next_chain,
                                            was_branch: true,
                                            report: rep,
                                        })
                                    } else {
                                        let rep = c.run(0, true)?;
                                        Ok(BatchOutcome {
                                            run_idx: *run_idx,
                                            root_seed: champion.base_seed,
                                            root_profile: champion.prefix_profile.clone(),
                                            branch_chain: next_chain,
                                            was_branch: true,
                                            report: rep,
                                        })
                                    }
                                })
                            }
                        };
                        match res {
                            Ok(o) => outcomes.lock().unwrap().push(o),
                            Err(e) => {
                                let mut g = first_err.lock().unwrap();
                                if g.is_none() {
                                    *g = Some(e);
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });

        if let Some(err) = first_err.into_inner().unwrap() {
            return Err(err);
        }

        let mut batch_out = outcomes.into_inner().unwrap();
        batch_out.sort_by_key(|o| o.run_idx);

        let mut hit_failure = false;
        for o in batch_out {
            runs_executed += 1;
            if o.was_branch {
                prefix_branches_executed += 1;
            }
            merged_sometimes.merge(&o.report.sometimes);
            merged_guidance.merge(&o.report.guidance);
            merged_hb.extend(o.report.hb_novelty.iter().copied());
            let prev_cov = merged_cov.len();
            merged_cov.extend(o.report.cov_edges.iter().copied());
            if merged_cov.len() > prev_cov {
                let pool = champions_by_id
                    .entry("__wasm_cov_novelty".to_string())
                    .or_default();
                pool.push(ChampionRecipe {
                    assertion_id: "__wasm_cov_novelty".to_string(),
                    score: merged_cov.len() as i128,
                    base_seed: o.root_seed,
                    prefix_profile: o.root_profile.clone(),
                    prefix_step: (o.report.steps / 2).max(1),
                    branch_chain: o.branch_chain.clone(),
                });
                pool.sort_by(|a, b| {
                    b.score
                        .cmp(&a.score)
                        .then_with(|| a.base_seed.0.cmp(&b.base_seed.0))
                });
                pool.dedup_by(|a, b| a.base_seed == b.base_seed && a.prefix_step == b.prefix_step);
                pool.truncate(k_cap);
            }

            for (aid, best) in &o.report.guidance.best_by_id {
                if best.step == 0 {
                    continue;
                }
                let pool = champions_by_id.entry(aid.clone()).or_default();
                pool.push(ChampionRecipe {
                    assertion_id: aid.clone(),
                    score: best.score,
                    base_seed: o.root_seed,
                    prefix_profile: o.root_profile.clone(),
                    prefix_step: best.step,
                    branch_chain: o.branch_chain.clone(),
                });
                pool.sort_by(|a, b| {
                    b.score
                        .cmp(&a.score)
                        .then_with(|| a.base_seed.0.cmp(&b.base_seed.0))
                        .then_with(|| a.prefix_step.cmp(&b.prefix_step))
                });
                pool.dedup_by(|a, b| a.base_seed == b.base_seed && a.prefix_step == b.prefix_step);
                pool.truncate(k_cap);
            }

            if let Some(v) = o.report.violations.first() {
                all_failures.push(SwarmFailure {
                    seed: o.root_seed,
                    steps: o.report.steps,
                    violation: v.clone(),
                    recorded_faults: o.report.recorded_faults,
                    merkle_root: o.report.cluster_merkle_root,
                    chaos_used: Some(o.root_profile.apply(base_chaos)),
                    branch_chain: o.branch_chain,
                });
                hit_failure = true;
            }
        }

        cursor = end;
        if cfg.stop_on_first && hit_failure {
            all_failures.truncate(1);
            break;
        }
    }

    let req_refs: Vec<&str> = cfg.required_sometimes.iter().map(String::as_str).collect();
    let missing_sometimes = merged_sometimes.missing(&req_refs);
    let champions: Vec<ChampionRecipe> = champions_by_id.into_values().flatten().collect();

    Ok(GuidedSwarmReport {
        runs_executed,
        prefix_branches_executed,
        failures: all_failures,
        sometimes: merged_sometimes,
        missing_sometimes,
        guidance: merged_guidance,
        total_hb_novelty: merged_hb.len(),
        total_cov_edges: merged_cov.len(),
        champions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::{diff_traces, export_trace_json, read_dettrace, write_dettrace};
    use detwasm_sim::{FaultOp, HostOutbox, NetMessage};
    use detwasm_snap::{NodeSnapshot, PageTree};
    use detwasm_types::{
        DetRng, IncarnationId, NodeId, SeqId, SimTimeNs, StepOutcome, TraceEntry, trace_kind,
    };
    use std::sync::Arc;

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
        };
        let v10 = InvariantViolation {
            kind: "STALE_LEADER_SPLIT_BRAIN".into(),
            sim_time_ns: SimTimeNs::ZERO,
            seq_id: SeqId(2),
            message: "Node 1 committed key=10 val=10 in stale term=1".into(),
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
            },
            merkle_root: PageHash::ZERO.to_hex(),
            branch_chain: Vec::new(),
        };
        let path = std::env::temp_dir().join(format!("detwasm_repro_{}.json", std::process::id()));
        art.save(&path).unwrap();
        let loaded = ReproArtifact::load(&path).unwrap();
        assert_eq!(loaded.seed, Seed64(1));
        assert_eq!(loaded.fault_tape.len(), 1);
        assert!(loaded.verify_wasm_bytes(good_bytes).is_ok());
        assert!(loaded.verify_wasm_bytes(b"different-wasm").is_err());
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
