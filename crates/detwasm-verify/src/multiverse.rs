//! 4 KiB CoW Multiverse Counterfactual Causality (`blame`) and Snapshot-Tree Model Checking (`explore`).
//!
//! Powered directly by `detwasm-snap`'s microsecond 4 KiB copy-on-write [`ClusterSnapshot`]
//! engine and BLAKE3 Merkle state hashing — enabling Antithesis-style counterfactual failure
//! probability attribution and Stateright-style explicit-state BFS/DFS model checking directly
//! over unmodified compiled `.wasm` binaries.

use std::collections::{BTreeSet, VecDeque};

use detwasm_sim::{ChaosConfig, SimCluster, SimNode};
use detwasm_snap::{NodeStateDiff, diff_node_snapshots};
use detwasm_types::{DetError, PageHash, Seed64, SnapshotId};
use serde::{Deserialize, Serialize};

/// Configuration for [`run_counterfactual_blame`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameConfig {
    /// Failing seed to diagnose.
    pub failing_seed: Seed64,
    /// Number of cluster nodes.
    pub num_nodes: u32,
    /// Maximum steps per rollout.
    pub max_steps: u64,
    /// Guest bug-mode flag.
    pub bug_mode: i32,
    /// Number of evenly spaced checkpoints along `[0, failure_step]`.
    pub checkpoints: usize,
    /// Number of independent counterfactual futures forked per checkpoint.
    pub branches_per_checkpoint: usize,
    /// Base chaos configuration used during replay and counterfactual branching.
    pub chaos: ChaosConfig,
}

/// Empirical failure probability measured by forking futures from a single 4 KiB CoW checkpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlameCheckpoint {
    /// Logical step at which this checkpoint was captured.
    pub step: u64,
    /// Number of forked futures that reproduced an invariant violation.
    pub failures: usize,
    /// Total counterfactual futures executed from this checkpoint.
    pub branches: usize,
    /// Empirical failure probability in percent (`0.0..=100.0`).
    pub failure_prob_pct: f64,
    /// Canonical cluster Merkle root at this checkpoint.
    pub merkle_root: PageHash,
}

/// Result of [`run_counterfactual_blame`].
#[derive(Debug, Clone)]
pub struct BlameReport {
    /// Original failing seed.
    pub failing_seed: Seed64,
    /// Whether the baseline seed actually reproduced an invariant violation.
    pub baseline_failed: bool,
    /// Step at which the first violation occurred on the baseline timeline.
    pub failure_step: u64,
    /// Human-readable description of the baseline violation (if any).
    pub failure_message: Option<String>,
    /// Ordered counterfactual probability curve `P(bug | t_i)` along the timeline.
    pub checkpoints: Vec<BlameCheckpoint>,
    /// Start step of the sharpest causal jump `Delta P(bug)`.
    pub causal_jump_from_step: u64,
    /// End step of the sharpest causal jump `Delta P(bug)`.
    pub causal_jump_to_step: u64,
    /// Magnitude of the sharpest causal jump in percentage points.
    pub causal_jump_delta_pct: f64,
    /// Byte-exact Wasm linear memory + global diffs across the causal inflection window.
    pub causal_memory_diffs: Vec<NodeStateDiff>,
    /// Total 4 KiB CoW snapshot restores performed.
    pub total_cow_restores: usize,
}

/// Runs Antithesis-style Counterfactual Causality Analysis (`detwasm blame`) over a failing seed.
///
/// 1. Executes `cfg.failing_seed` forward while taking 4 KiB CoW snapshots at evenly spaced
///    checkpoints up to the first invariant violation step `t_fail`.
/// 2. At each checkpoint `t_i`, restores the CoW snapshot and forks `cfg.branches_per_checkpoint`
///    independent futures with fresh deterministic chaos/scheduler seeds to estimate `P(bug | t_i)`.
/// 3. Identifies the window `[t_{j-1}, t_j]` maximizing `P(bug | t_j) - P(bug | t_{j-1})` and
///    computes byte-exact Wasm memory + global diffs (`diff_node_snapshots`) across that window.
pub fn run_counterfactual_blame<N, F>(
    cfg: &BlameConfig,
    make_nodes: F,
) -> Result<BlameReport, DetError>
where
    N: SimNode,
    F: Fn(Seed64, u32) -> Result<Vec<N>, DetError>,
{
    let nodes = make_nodes(cfg.failing_seed, cfg.num_nodes)?;
    let mut cluster = SimCluster::new(cfg.failing_seed, nodes, cfg.chaos.clone(), cfg.bug_mode)?;

    // First pass: run baseline to find exact failure step (and capture stride snapshots).
    let num_ckpts = cfg.checkpoints.clamp(2, 32);
    let initial_stride = (cfg.max_steps / num_ckpts as u64).max(1);
    let mut captured: Vec<(u64, SnapshotId, PageHash)> = Vec::new();
    let (root_id, _) = cluster.snapshot(None)?;
    let root_hash = cluster
        .snapshots
        .get(root_id)
        .map(|s| s.cluster_hash)
        .unwrap_or(PageHash([0u8; 32]));
    captured.push((0, root_id, root_hash));

    let mut parent = Some(root_id);
    let mut failure_step = 0u64;
    let mut failure_message = None;
    let mut baseline_failed = false;

    for step in 1..=cfg.max_steps {
        if !cluster.step_once()? {
            break;
        }
        if !cluster.violations().is_empty() {
            baseline_failed = true;
            failure_step = step;
            failure_message = Some(cluster.violations()[0].message.clone());
            let (sid, _) = cluster.snapshot(parent)?;
            let h = cluster
                .snapshots
                .get(sid)
                .map(|s| s.cluster_hash)
                .unwrap_or(PageHash([0u8; 32]));
            captured.push((step, sid, h));
            break;
        }
        if step % initial_stride == 0 {
            let (sid, _) = cluster.snapshot(parent)?;
            let h = cluster
                .snapshots
                .get(sid)
                .map(|s| s.cluster_hash)
                .unwrap_or(PageHash([0u8; 32]));
            captured.push((step, sid, h));
            parent = Some(sid);
        }
    }

    if !baseline_failed {
        return Ok(BlameReport {
            failing_seed: cfg.failing_seed,
            baseline_failed: false,
            failure_step: 0,
            failure_message: None,
            checkpoints: Vec::new(),
            causal_jump_from_step: 0,
            causal_jump_to_step: 0,
            causal_jump_delta_pct: 0.0,
            causal_memory_diffs: Vec::new(),
            total_cow_restores: 0,
        });
    }

    // Re-sample evenly if the bug occurred very early so we have rich checkpoint resolution.
    if captured.len() < 3 && failure_step >= 2 {
        let fine_nodes = make_nodes(cfg.failing_seed, cfg.num_nodes)?;
        cluster = SimCluster::new(
            cfg.failing_seed,
            fine_nodes,
            cfg.chaos.clone(),
            cfg.bug_mode,
        )?;
        captured.clear();
        let (r_id, _) = cluster.snapshot(None)?;
        let r_h = cluster
            .snapshots
            .get(r_id)
            .map(|s| s.cluster_hash)
            .unwrap_or(PageHash([0u8; 32]));
        captured.push((0, r_id, r_h));
        let mut p = Some(r_id);
        let fine_stride = (failure_step / num_ckpts as u64).max(1);
        for step in 1..=failure_step {
            if !cluster.step_once()? {
                break;
            }
            if step == failure_step || step % fine_stride == 0 {
                let (sid, _) = cluster.snapshot(p)?;
                let h = cluster
                    .snapshots
                    .get(sid)
                    .map(|s| s.cluster_hash)
                    .unwrap_or(PageHash([0u8; 32]));
                captured.push((step, sid, h));
                p = Some(sid);
            }
        }
    }

    let branches = cfg.branches_per_checkpoint.max(1);
    let mut checkpoints = Vec::with_capacity(captured.len());
    let mut total_cow_restores = 0usize;
    let remaining_horizon = failure_step.saturating_add(32).min(cfg.max_steps);

    for (idx, &(ckpt_step, snap_id, merkle_root)) in captured.iter().enumerate() {
        let mut failures = 0usize;
        for b in 0..branches {
            cluster.restore(snap_id)?;
            total_cow_restores += 1;
            if !cluster.violations().is_empty() {
                failures += 1;
                continue;
            }
            let branch_seed = Seed64(
                cfg.failing_seed
                    .0
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    .wrapping_add((idx as u64).wrapping_mul(1_000_003))
                    .wrapping_add(b as u64 + 1),
            );
            cluster.fork_branch(branch_seed, cfg.chaos.clone());
            let steps_left = remaining_horizon.saturating_sub(ckpt_step);
            for _ in 0..steps_left {
                if !cluster.step_once()? {
                    break;
                }
                if !cluster.violations().is_empty() {
                    failures += 1;
                    break;
                }
            }
        }
        let failure_prob_pct = (failures as f64 / branches as f64) * 100.0;
        checkpoints.push(BlameCheckpoint {
            step: ckpt_step,
            failures,
            branches,
            failure_prob_pct,
            merkle_root,
        });
    }

    // Locate sharpest positive causal jump ΔP(bug) between adjacent checkpoints.
    let mut best_from_idx = 0usize;
    let mut best_to_idx = checkpoints.len().saturating_sub(1);
    let mut best_delta = f64::NEG_INFINITY;
    for w in 0..checkpoints.len().saturating_sub(1) {
        let delta = checkpoints[w + 1].failure_prob_pct - checkpoints[w].failure_prob_pct;
        if delta > best_delta {
            best_delta = delta;
            best_from_idx = w;
            best_to_idx = w + 1;
        }
    }
    if best_delta.is_infinite() {
        best_delta = 0.0;
    }

    // Compute byte-exact Wasm linear memory + global diffs across the causal inflection window.
    let mut causal_memory_diffs = Vec::new();
    if let (Some(snap_a), Some(snap_b)) = (
        cluster.snapshots.get(captured[best_from_idx].1),
        cluster.snapshots.get(captured[best_to_idx].1),
    ) {
        for (na, nb) in snap_a.nodes.iter().zip(snap_b.nodes.iter()) {
            let d = diff_node_snapshots(na, nb, 32);
            if d.total_differing_pages > 0 || !d.global_diffs.is_empty() {
                causal_memory_diffs.push(d);
            }
        }
    }

    Ok(BlameReport {
        failing_seed: cfg.failing_seed,
        baseline_failed: true,
        failure_step,
        failure_message,
        causal_jump_from_step: checkpoints[best_from_idx].step,
        causal_jump_to_step: checkpoints[best_to_idx].step,
        causal_jump_delta_pct: best_delta,
        checkpoints,
        causal_memory_diffs,
        total_cow_restores,
    })
}

/// Traversal strategy for [`run_snapshot_tree_explorer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExploreStrategy {
    /// Breadth-first search (finds minimum-depth counterexamples).
    Bfs,
    /// Depth-first search (reaches deep protocol states quickly with bounded frontier).
    Dfs,
}

/// Configuration for [`run_snapshot_tree_explorer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploreConfig {
    /// Base seed for initial cluster boot and deterministic branch derivation.
    pub base_seed: Seed64,
    /// Number of cluster nodes.
    pub num_nodes: u32,
    /// Guest bug-mode flag.
    pub bug_mode: i32,
    /// Traversal strategy (`Bfs` or `Dfs`).
    pub strategy: ExploreStrategy,
    /// Maximum search depth (number of branching epochs).
    pub max_depth: usize,
    /// Number of distinct fault/schedule branches explored per frontier state.
    pub branch_factor: usize,
    /// Discrete simulation steps executed per tree edge.
    pub stride_steps: u64,
    /// Hard cap on total states explored before stopping cleanly.
    pub max_states: usize,
    /// Base chaos configuration.
    pub chaos: ChaosConfig,
}

/// Result of [`run_snapshot_tree_explorer`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExploreReport {
    /// Traversal strategy used.
    pub strategy: ExploreStrategy,
    /// Total state transitions evaluated (including pruned duplicates).
    pub states_explored: usize,
    /// Distinct cluster states admitted into the BLAKE3 Merkle visited set.
    pub unique_states: usize,
    /// Duplicate cluster states pruned via 4 KiB CoW Merkle state-hash deduplication.
    pub states_pruned: usize,
    /// Deepest tree level reached during exploration.
    pub max_depth_reached: usize,
    /// Total 4 KiB CoW snapshot restores performed.
    pub total_cow_restores: usize,
    /// Whether an invariant violation counterexample was found.
    pub counterexample_found: bool,
    /// Tree depth of the counterexample (minimal when `strategy == Bfs`).
    pub counterexample_depth: Option<usize>,
    /// Exact sequence of deterministic branch seeds reproducing the counterexample from root.
    pub counterexample_branch_seeds: Vec<u64>,
    /// Human-readable description of the violation (if found).
    pub violation_message: Option<String>,
}

/// Runs explicit-state BFS/DFS model checking directly over compiled Wasm binaries using 4 KiB
/// CoW snapshots and BLAKE3 Merkle state-hash deduplication.
///
/// Unlike native Rust model checkers (`Stateright`) that require rewriting the system into
/// `Clone + Hash + Eq` actor structs, this explorer hashes the full linear memory + globals +
/// scheduler state of any compiled `.wasm` cluster automatically and prunes isomorphic states.
pub fn run_snapshot_tree_explorer<N, F>(
    cfg: &ExploreConfig,
    make_nodes: F,
) -> Result<ExploreReport, DetError>
where
    N: SimNode,
    F: Fn(Seed64, u32) -> Result<Vec<N>, DetError>,
{
    let nodes = make_nodes(cfg.base_seed, cfg.num_nodes)?;
    let mut cluster = SimCluster::new(cfg.base_seed, nodes, cfg.chaos.clone(), cfg.bug_mode)?;

    let (root_id, _) = cluster.snapshot(None)?;
    let root_hash = cluster
        .snapshots
        .get(root_id)
        .map(|s| s.cluster_hash)
        .unwrap_or(PageHash([0u8; 32]));

    let mut visited: BTreeSet<PageHash> = BTreeSet::new();
    visited.insert(root_hash);

    // Frontier entries: (snapshot_id, depth, branch_seed_path)
    let mut frontier: VecDeque<(SnapshotId, usize, Vec<u64>)> = VecDeque::new();
    frontier.push_back((root_id, 0, Vec::new()));

    let branch_factor = cfg.branch_factor.max(1);
    let stride = cfg.stride_steps.max(1);
    let max_states = cfg.max_states.max(1);

    let mut states_explored = 0usize;
    let mut states_pruned = 0usize;
    let mut max_depth_reached = 0usize;
    let mut total_cow_restores = 0usize;

    while states_explored < max_states {
        let next_item = match cfg.strategy {
            ExploreStrategy::Bfs => frontier.pop_front(),
            ExploreStrategy::Dfs => frontier.pop_back(),
        };
        let Some((snap_id, depth, path)) = next_item else {
            break;
        };
        if depth >= cfg.max_depth {
            continue;
        }

        for b in 0..branch_factor {
            if states_explored >= max_states {
                break;
            }
            cluster.restore(snap_id)?;
            total_cow_restores += 1;

            let branch_seed_val = cfg
                .base_seed
                .0
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(((depth + 1) as u64).wrapping_mul(1_000_003))
                .wrapping_add((states_explored as u64).wrapping_mul(97))
                .wrapping_add(b as u64 + 1);
            cluster.fork_branch(Seed64(branch_seed_val), cfg.chaos.clone());

            let mut violated = None;
            for _ in 0..stride {
                if !cluster.step_once()? {
                    break;
                }
                if !cluster.violations().is_empty() {
                    violated = Some(cluster.violations()[0].message.clone());
                    break;
                }
            }
            states_explored += 1;
            let next_depth = depth + 1;
            if next_depth > max_depth_reached {
                max_depth_reached = next_depth;
            }

            let mut next_path = path.clone();
            next_path.push(branch_seed_val);

            if let Some(msg) = violated {
                return Ok(ExploreReport {
                    strategy: cfg.strategy,
                    states_explored,
                    unique_states: visited.len(),
                    states_pruned,
                    max_depth_reached,
                    total_cow_restores,
                    counterexample_found: true,
                    counterexample_depth: Some(next_depth),
                    counterexample_branch_seeds: next_path,
                    violation_message: Some(msg),
                });
            }

            let (child_id, _) = cluster.snapshot(Some(snap_id))?;
            let child_hash = cluster
                .snapshots
                .get(child_id)
                .map(|s| s.cluster_hash)
                .unwrap_or(PageHash([0u8; 32]));
            if visited.insert(child_hash) {
                if next_depth < cfg.max_depth {
                    frontier.push_back((child_id, next_depth, next_path));
                }
            } else {
                states_pruned += 1;
            }
        }
    }

    Ok(ExploreReport {
        strategy: cfg.strategy,
        states_explored,
        unique_states: visited.len(),
        states_pruned,
        max_depth_reached,
        total_cow_restores,
        counterexample_found: false,
        counterexample_depth: None,
        counterexample_branch_seeds: Vec::new(),
        violation_message: None,
    })
}
