//! 4 KiB CoW Multiverse Counterfactual Causality (`blame`) and Snapshot-Tree Model Checking (`explore`).
//!
//! Powered directly by `detwasm-snap`'s microsecond 4 KiB copy-on-write `ClusterSnapshot`
//! engine and BLAKE3 Merkle state hashing — enabling Antithesis-style counterfactual failure
//! probability attribution with binary-search causal refinement and Stateright-style explicit-state
//! BFS/DFS model checking directly over unmodified compiled `.wasm` binaries.

use std::collections::{BTreeSet, VecDeque};

use detwasm_sim::{ChaosConfig, SchedulerMode, SimCluster, SimNode};
use detwasm_snap::{
    NodeStateDiff, SpinBitstate, braid_recency_keep_steps, diff_node_snapshots,
    revolve_binomial_split,
};
use detwasm_types::{DetError, NodeId, PageHash, Seed64, SnapshotId, TraceEntry, trace_kind};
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
    /// Number of evenly spaced initial checkpoints along `[0, failure_step]`.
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
    /// Ordered counterfactual probability curve `P(bug | t_i)` along the timeline (including binary-search refinements).
    pub checkpoints: Vec<BlameCheckpoint>,
    /// Start step of the refined sharpest causal jump `Delta P(bug)`.
    pub causal_jump_from_step: u64,
    /// End step of the refined sharpest causal jump `Delta P(bug)`.
    pub causal_jump_to_step: u64,
    /// Magnitude of the refined sharpest causal jump in percentage points.
    pub causal_jump_delta_pct: f64,
    /// Exact 80-byte [`TraceEntry`] events executed inside the refined causal window `(from..=to]`.
    pub causal_events: Vec<TraceEntry>,
    /// Byte-exact Wasm linear memory + global diffs across the refined causal inflection window.
    pub causal_memory_diffs: Vec<NodeStateDiff>,
    /// Total 4 KiB CoW snapshot restores performed.
    pub total_cow_restores: usize,
}

/// Computes which interior checkpoint index to evict under Braid exponential recency when
/// checkpoints are captured every `initial_stride` steps.
///
/// Maps `step` into stride-index space (`step / initial_stride`) before calling
/// [`braid_recency_keep_steps`] so the kept exponential schedule aligns with actual captured
/// checkpoints instead of degenerating into FIFO eviction when `initial_stride > 1`.
fn braid_evict_index<T>(
    captured: &[(u64, T, PageHash, usize)],
    current_step: u64,
    initial_stride: u64,
    num_ckpts: usize,
) -> Option<usize> {
    if captured.len() <= 2 {
        return None;
    }
    let stride = initial_stride.max(1);
    let stride_idx = current_step / stride;
    let keep_steps: BTreeSet<u64> = braid_recency_keep_steps(stride_idx, num_ckpts)
        .into_iter()
        .map(|k| k.saturating_mul(stride))
        .collect();
    // Prefer evicting an interior checkpoint outside the Braid recency schedule; fall back to
    // the oldest interior checkpoint (index 1) only if every interior slot is in `keep_steps`.
    (1..captured.len() - 1)
        .find(|&pos| !keep_steps.contains(&captured[pos].0))
        .or(Some(1))
}

fn evict_captured_slot<N: SimNode>(
    captured: &mut Vec<(u64, SnapshotId, PageHash, usize)>,
    cluster: &mut SimCluster<N>,
    current_step: u64,
    initial_stride: u64,
    num_ckpts: usize,
) {
    while captured.len() >= num_ckpts {
        let evict_pos = braid_evict_index(captured, current_step, initial_stride, num_ckpts)
            .unwrap_or_else(|| captured.len().saturating_sub(1));
        if evict_pos == 0 || evict_pos >= captured.len() {
            break;
        }
        let (_, evict_sid, _, _) = captured.remove(evict_pos);
        cluster.release_snapshot(evict_sid);
    }
}

fn eval_checkpoint_prob<N: SimNode>(
    cluster: &mut SimCluster<N>,
    cfg: &BlameConfig,
    snap_id: SnapshotId,
    ckpt_step: u64,
    remaining_horizon: u64,
    total_cow_restores: &mut usize,
) -> Result<(usize, f64), DetError> {
    let branches = cfg.branches_per_checkpoint.max(1);
    let mut failures = 0usize;
    for b in 0..branches {
        cluster.restore(snap_id)?;
        cluster.enable_trace_recording(false);
        *total_cow_restores += 1;
        if !cluster.violations().is_empty() {
            failures += 1;
            continue;
        }
        // Paired Common Random Numbers (CRN): branch `b` uses the same future chaos seed across
        // all checkpoints (independent of `ckpt_step`), reducing estimator variance on ΔP(bug).
        let branch_seed = Seed64(
            cfg.failing_seed
                .0
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add((b as u64 + 1).wrapping_mul(0xBF58_476D_1CE4_E5B9)),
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
    let prob = (failures as f64 / branches as f64) * 100.0;
    Ok((failures, prob))
}

/// Runs Antithesis-style Counterfactual Causality Analysis (`detwasm blame`) over a failing seed,
/// followed by automatic binary-search refinement down to a `<= 2` step causal inflection window.
///
/// 1. Executes `cfg.failing_seed` forward with trace recording enabled while taking 4 KiB CoW
///    snapshots at evenly spaced checkpoints up to the first invariant violation step `t_fail`.
/// 2. At each checkpoint `t_i`, restores the CoW snapshot and forks `cfg.branches_per_checkpoint`
///    independent futures with fresh deterministic chaos/scheduler seeds to estimate `P(bug | t_i)`.
/// 3. Locates the steepest jump `[lo, hi]` and automatically binary-searches inside `[lo, hi]`
///    until `hi - lo <= 2`, extracting the exact [`TraceEntry`] events and byte-exact Wasm linear
///    memory + global diffs (`diff_node_snapshots`) across that tight causal window.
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
    cluster.enable_trace_recording(true);

    let num_ckpts = cfg.checkpoints.clamp(2, 32);
    let initial_stride = (cfg.max_steps / num_ckpts as u64).max(1);
    let mut captured: Vec<(u64, SnapshotId, PageHash, usize)> = Vec::new();
    let (root_id, _) = cluster.snapshot(None)?;
    let root_hash = cluster
        .snapshots
        .get(root_id)
        .map(|s| s.cluster_hash)
        .unwrap_or(PageHash([0u8; 32]));
    captured.push((0, root_id, root_hash, cluster.trace_entries.len()));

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
            // Enforce strict `num_ckpts` RAM slot ceiling BEFORE taking/pushing the failure checkpoint.
            evict_captured_slot(&mut captured, &mut cluster, step, initial_stride, num_ckpts);
            let parent = captured.last().map(|c| c.1);
            let (sid, _) = cluster.snapshot(parent)?;
            let h = cluster
                .snapshots
                .get(sid)
                .map(|s| s.cluster_hash)
                .unwrap_or(PageHash([0u8; 32]));
            captured.push((step, sid, h, cluster.trace_entries.len()));
            break;
        }
        if step % initial_stride == 0 {
            // Enforce strict `num_ckpts` RAM slot ceiling via stride-aligned Braid exponential recency eviction.
            evict_captured_slot(&mut captured, &mut cluster, step, initial_stride, num_ckpts);
            let parent = captured.last().map(|c| c.1);
            let (sid, _) = cluster.snapshot(parent)?;
            let h = cluster
                .snapshots
                .get(sid)
                .map(|s| s.cluster_hash)
                .unwrap_or(PageHash([0u8; 32]));
            captured.push((step, sid, h, cluster.trace_entries.len()));
        }
    }

    if !baseline_failed {
        for &(_, sid, _, _) in captured.iter().rev() {
            cluster.release_snapshot(sid);
        }
        return Ok(BlameReport {
            failing_seed: cfg.failing_seed,
            baseline_failed: false,
            failure_step: 0,
            failure_message: None,
            checkpoints: Vec::new(),
            causal_jump_from_step: 0,
            causal_jump_to_step: 0,
            causal_jump_delta_pct: 0.0,
            causal_events: Vec::new(),
            causal_memory_diffs: Vec::new(),
            total_cow_restores: 0,
        });
    }

    let mut baseline_trace: Vec<TraceEntry> = cluster.trace_entries.to_vec();

    // Re-sample using Griewank (2000) optimal binomial Revolve checkpoint placement when the
    // failure occurred too early for coarse stride resolution.
    if captured.len() < 3 && failure_step >= 2 {
        let fine_nodes = make_nodes(cfg.failing_seed, cfg.num_nodes)?;
        cluster = SimCluster::new(
            cfg.failing_seed,
            fine_nodes,
            cfg.chaos.clone(),
            cfg.bug_mode,
        )?;
        cluster.enable_trace_recording(true);
        captured.clear();
        let (r_id, _) = cluster.snapshot(None)?;
        let r_h = cluster
            .snapshots
            .get(r_id)
            .map(|s| s.cluster_hash)
            .unwrap_or(PageHash([0u8; 32]));
        captured.push((0, r_id, r_h, cluster.trace_entries.len()));

        // Compute optimal Griewank Revolve binomial checkpoint positions within `[0, failure_step]`.
        let mut target_steps: BTreeSet<u64> = BTreeSet::new();
        target_steps.insert(failure_step);
        let mut start = 0usize;
        let total = failure_step as usize;
        let mut avail = num_ckpts.saturating_sub(1);
        while avail > 1 && start < total {
            let span = total - start;
            let split = revolve_binomial_split(span, avail);
            if split == 0 || start + split >= total {
                break;
            }
            start += split;
            target_steps.insert(start as u64);
            avail -= 1;
        }

        let mut p = Some(r_id);
        for step in 1..=failure_step {
            if !cluster.step_once()? {
                break;
            }
            if target_steps.contains(&step) {
                let (sid, _) = cluster.snapshot(p)?;
                let h = cluster
                    .snapshots
                    .get(sid)
                    .map(|s| s.cluster_hash)
                    .unwrap_or(PageHash([0u8; 32]));
                captured.push((step, sid, h, cluster.trace_entries.len()));
                p = Some(sid);
            }
        }
        baseline_trace = cluster.trace_entries.to_vec();
    }

    let branches = cfg.branches_per_checkpoint.max(1);
    let mut checkpoints = Vec::with_capacity(captured.len() + 8);
    let mut total_cow_restores = 0usize;
    let remaining_horizon = cfg.max_steps;

    for &(ckpt_step, snap_id, merkle_root, _) in &captured {
        let (failures, failure_prob_pct) = eval_checkpoint_prob(
            &mut cluster,
            cfg,
            snap_id,
            ckpt_step,
            remaining_horizon,
            &mut total_cow_restores,
        )?;
        checkpoints.push(BlameCheckpoint {
            step: ckpt_step,
            failures,
            branches,
            failure_prob_pct,
            merkle_root,
        });
    }

    // Locate sharpest positive causal jump ΔP(bug) between adjacent coarse checkpoints.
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

    // Binary-search causal refinement inside [lo..hi] down to hi - lo <= 2.
    let mut lo_step = captured[best_from_idx].0;
    let mut lo_snap = captured[best_from_idx].1;
    let mut lo_trace_len = captured[best_from_idx].3;
    let mut lo_prob = checkpoints[best_from_idx].failure_prob_pct;

    let mut hi_step = captured[best_to_idx].0;
    let mut hi_snap = captured[best_to_idx].1;
    let mut hi_trace_len = captured[best_to_idx].3;
    let mut hi_prob = checkpoints[best_to_idx].failure_prob_pct;
    let coarse_lo_snap = lo_snap;
    let coarse_hi_snap = hi_snap;

    let mut refine_snaps: Vec<SnapshotId> = Vec::new();
    let max_refine_iters =
        (hi_step.saturating_sub(lo_step).max(1).ilog2() as u64).saturating_add(4);
    let mut refine_iter = 0u64;
    while hi_step.saturating_sub(lo_step) > 2 && refine_iter < max_refine_iters {
        refine_iter += 1;
        let mid_step = lo_step + (hi_step - lo_step) / 2;
        if mid_step <= lo_step || mid_step >= hi_step {
            break;
        }
        // Advance along the exact baseline timeline from lo_snap to mid_step.
        cluster.restore(lo_snap)?;
        total_cow_restores += 1;
        let base_trace_len = cluster.trace_entries.len();
        cluster.enable_trace_recording(true);
        let mut cur = lo_step;
        while cur < mid_step {
            if !cluster.step_once()? {
                break;
            }
            cur += 1;
        }
        if cur <= lo_step {
            break;
        }
        let (mid_snap, _) = cluster.snapshot(Some(lo_snap))?;
        refine_snaps.push(mid_snap);
        let mid_hash = cluster
            .snapshots
            .get(mid_snap)
            .map(|s| s.cluster_hash)
            .unwrap_or(PageHash([0u8; 32]));
        let mid_trace_len =
            lo_trace_len + cluster.trace_entries.len().saturating_sub(base_trace_len);

        let (mid_failures, mid_prob) = eval_checkpoint_prob(
            &mut cluster,
            cfg,
            mid_snap,
            cur,
            remaining_horizon,
            &mut total_cow_restores,
        )?;
        checkpoints.push(BlameCheckpoint {
            step: cur,
            failures: mid_failures,
            branches,
            failure_prob_pct: mid_prob,
            merkle_root: mid_hash,
        });

        let left_delta = mid_prob - lo_prob;
        let right_delta = hi_prob - mid_prob;
        if left_delta >= right_delta {
            hi_step = cur;
            hi_snap = mid_snap;
            hi_trace_len = mid_trace_len;
            hi_prob = mid_prob;
        } else {
            lo_step = cur;
            lo_snap = mid_snap;
            lo_trace_len = mid_trace_len;
            lo_prob = mid_prob;
        }
    }

    checkpoints.sort_by_key(|c| c.step);
    let refined_delta = hi_prob - lo_prob;

    // Extract exact baseline TraceEntry events inside the refined causal window.
    let t_start = lo_trace_len.min(baseline_trace.len());
    let t_end = hi_trace_len.min(baseline_trace.len());
    let causal_events = if t_start <= t_end {
        baseline_trace[t_start..t_end].to_vec()
    } else {
        Vec::new()
    };

    // Compute byte-exact Wasm linear memory + global diffs across the refined causal window,
    // falling back to the enclosing coarse bracket if the refined window only held scheduler events.
    let mut causal_memory_diffs = Vec::new();
    if let (Some(snap_a), Some(snap_b)) = (
        cluster.snapshots.get(lo_snap),
        cluster.snapshots.get(hi_snap),
    ) {
        for (na, nb) in snap_a.nodes.iter().zip(snap_b.nodes.iter()) {
            let d = diff_node_snapshots(na, nb, 32);
            if d.total_differing_pages > 0 || !d.global_diffs.is_empty() {
                causal_memory_diffs.push(d);
            }
        }
    }
    if causal_memory_diffs.is_empty()
        && (coarse_lo_snap != lo_snap || coarse_hi_snap != hi_snap)
        && let (Some(snap_a), Some(snap_b)) = (
            cluster.snapshots.get(coarse_lo_snap),
            cluster.snapshots.get(coarse_hi_snap),
        )
    {
        for (na, nb) in snap_a.nodes.iter().zip(snap_b.nodes.iter()) {
            let d = diff_node_snapshots(na, nb, 32);
            if d.total_differing_pages > 0 || !d.global_diffs.is_empty() {
                causal_memory_diffs.push(d);
            }
        }
    }
    for sid in refine_snaps.into_iter().rev() {
        cluster.release_snapshot(sid);
    }
    for &(_, sid, _, _) in captured.iter().rev() {
        cluster.release_snapshot(sid);
    }

    Ok(BlameReport {
        failing_seed: cfg.failing_seed,
        baseline_failed: true,
        failure_step,
        failure_message,
        causal_jump_from_step: lo_step,
        causal_jump_to_step: hi_step,
        causal_jump_delta_pct: refined_delta,
        causal_events,
        checkpoints,
        causal_memory_diffs,
        total_cow_restores,
    })
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Renders a self-contained HTML + inline SVG counterfactual causality report (`P(bug | t)` curve,
/// refined causal events, and byte-exact Wasm linear memory + global diffs) for [`BlameReport`].
pub fn export_blame_html_report(report: &BlameReport) -> String {
    let w = 720.0f64;
    let h = 240.0f64;
    let pad_l = 52.0f64;
    let pad_r = 24.0f64;
    let pad_t = 20.0f64;
    let pad_b = 36.0f64;
    let plot_w = w - pad_l - pad_r;
    let plot_h = h - pad_t - pad_b;
    let max_step = report
        .checkpoints
        .last()
        .map(|c| c.step)
        .unwrap_or(1)
        .max(1) as f64;

    let mut poly_pts = String::new();
    let mut circles = String::new();
    for ck in &report.checkpoints {
        let x = pad_l + (ck.step as f64 / max_step) * plot_w;
        let y = pad_t + plot_h - (ck.failure_prob_pct.clamp(0.0, 100.0) / 100.0) * plot_h;
        poly_pts.push_str(&format!("{x:.1},{y:.1} "));
        let in_win =
            ck.step >= report.causal_jump_from_step && ck.step <= report.causal_jump_to_step;
        let fill = if in_win { "#e11d48" } else { "#2563eb" };
        circles.push_str(&format!(
            "<circle cx=\"{x:.1}\" cy=\"{y:.1}\" r=\"4\" fill=\"{fill}\"><title>step={} P(bug)={:.1}%</title></circle>",
            ck.step, ck.failure_prob_pct
        ));
    }
    let x_lo = pad_l + (report.causal_jump_from_step as f64 / max_step) * plot_w;
    let x_hi = pad_l + (report.causal_jump_to_step as f64 / max_step) * plot_w;
    let band_w = (x_hi - x_lo).max(4.0);

    let mut event_rows = String::new();
    for ev in &report.causal_events {
        event_rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>Node {}</td><td>{} ns</td></tr>",
            ev.seq_id,
            trace_kind::name(ev.event_kind),
            ev.node_id,
            ev.sim_time_ns
        ));
    }
    if event_rows.is_empty() {
        event_rows.push_str("<tr><td colspan=\"4\">No trace events captured in window.</td></tr>");
    }

    let mut diff_rows = String::new();
    for d in &report.causal_memory_diffs {
        diff_rows.push_str(&format!(
            "<tr><td>Node {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            d.node_id.0,
            d.total_differing_pages,
            d.memory_diffs.len(),
            d.global_diffs.len()
        ));
    }
    if diff_rows.is_empty() {
        diff_rows.push_str(
            "<tr><td colspan=\"4\">No linear-memory or global mutations in window.</td></tr>",
        );
    }

    let viol = html_escape(report.failure_message.as_deref().unwrap_or("No violation"));
    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>detwasm Counterfactual Blame Report (seed={seed})</title>
<style>
  body {{ font-family: system-ui, -apple-system, sans-serif; margin: 28px auto; max-width: 820px; color: #0f172a; line-height: 1.45; }}
  .kpi {{ display: flex; gap: 16px; flex-wrap: wrap; margin: 16px 0; }}
  .card {{ background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 12px 16px; min-width: 145px; }}
  .card b {{ display: block; font-size: 1.25rem; color: #0f172a; }}
  .viol {{ background: #fff1f2; border-left: 4px solid #e11d48; padding: 10px 14px; margin: 14px 0; font-family: ui-monospace, monospace; font-size: 0.9rem; }}
  table {{ width: 100%; border-collapse: collapse; margin: 12px 0 24px; font-size: 0.9rem; }}
  th, td {{ border: 1px solid #e2e8f0; padding: 6px 10px; text-align: left; }}
  th {{ background: #f1f5f9; }}
</style>
</head>
<body>
<h1>detwasm Counterfactual Causality Report</h1>
<div class="kpi">
  <div class="card">Seed<b>{seed}</b></div>
  <div class="card">Failure Step<b>{fail_step}</b></div>
  <div class="card">Causal Window<b>[{lo}..{hi}]</b></div>
  <div class="card">Delta P(bug)<b>{delta:+.1}%</b></div>
  <div class="card">4 KiB CoW Restores<b>{restores}</b></div>
</div>
<div class="viol">{viol}</div>
<h2>Counterfactual Failure Probability Curve P(bug | t)</h2>
<svg width="{w}" height="{h}" viewBox="0 0 {w} {h}" xmlns="http://www.w3.org/2000/svg" style="background:#ffffff;border:1px solid #cbd5e1;border-radius:8px;">
  <rect x="{x_lo:.1}" y="{pad_t:.1}" width="{band_w:.1}" height="{plot_h:.1}" fill="#ffe4e6" />
  <line x1="{pad_l}" y1="{pad_t}" x2="{pad_l}" y2="{y_axis_end:.1}" stroke="#64748b" />
  <line x1="{pad_l}" y1="{y_axis_end:.1}" x2="{x_axis_end:.1}" y2="{y_axis_end:.1}" stroke="#64748b" />
  <text x="8" y="{y_top_lbl:.1}" font-size="11" fill="#475569">100%</text>
  <text x="16" y="{y_axis_end:.1}" font-size="11" fill="#475569">0%</text>
  <text x="{pad_l}" y="{h_lbl:.1}" font-size="11" fill="#475569">step 0</text>
  <text x="{x_axis_end:.1}" y="{h_lbl:.1}" text-anchor="end" font-size="11" fill="#475569">step {max_step_int}</text>
  <polyline fill="none" stroke="#2563eb" stroke-width="2.5" points="{poly_pts}" />
  {circles}
</svg>
<h2>Exact Trace Events in Causal Window [{lo}..{hi}]</h2>
<table>
  <thead><tr><th>Seq</th><th>Kind</th><th>Node</th><th>Sim Time</th></tr></thead>
  <tbody>{event_rows}</tbody>
</table>
<h2>Wasm Linear-Memory &amp; Global Diffs Across Causal Window</h2>
<table>
  <thead><tr><th>Node</th><th>Dirty 4 KiB Pages</th><th>Byte Diff Spans</th><th>Global Diffs</th></tr></thead>
  <tbody>{diff_rows}</tbody>
</table>
</body>
</html>
"##,
        seed = report.failing_seed.0,
        fail_step = report.failure_step,
        lo = report.causal_jump_from_step,
        hi = report.causal_jump_to_step,
        delta = report.causal_jump_delta_pct,
        restores = report.total_cow_restores,
        viol = viol,
        w = w,
        h = h,
        x_lo = x_lo,
        pad_t = pad_t,
        band_w = band_w,
        plot_h = plot_h,
        pad_l = pad_l,
        y_axis_end = pad_t + plot_h,
        x_axis_end = pad_l + plot_w,
        y_top_lbl = pad_t + 4.0,
        h_lbl = h - 10.0,
        max_step_int = max_step as u64,
        poly_pts = poly_pts,
        circles = circles,
        event_rows = event_rows,
        diff_rows = diff_rows,
    )
}

/// Default hard cap on concurrently live frontier snapshots held by [`run_snapshot_tree_explorer`].
pub const DEFAULT_MAX_LIVE_SNAPSHOTS: usize = 2_048;

/// Default hard cap on exact `PageHash` entries retained in the `visited` set before falling back
/// to the bounded `SpinBitstate` filter.
pub const DEFAULT_MAX_VISITED_STATES: usize = 250_000;

fn default_max_live_snapshots() -> usize {
    DEFAULT_MAX_LIVE_SNAPSHOTS
}

fn default_max_visited_states() -> usize {
    DEFAULT_MAX_VISITED_STATES
}

/// Traversal strategy for [`run_snapshot_tree_explorer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExploreStrategy {
    /// Breadth-first search (finds minimum-depth counterexamples).
    Bfs,
    /// Depth-first search (reaches deep protocol states quickly with bounded frontier).
    Dfs,
    /// Level-by-level Beam search retaining the top `width` highest-novelty states per depth.
    Beam {
        /// Maximum number of frontier states carried into the next depth level.
        width: usize,
    },
}

/// Explicit semantic protocol action explored at each frontier node in [`run_snapshot_tree_explorer`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExploreAction {
    /// Normal message delivery with baseline chaos parameters.
    Normal,
    /// Temporary high packet-drop burst (`25%` drop rate).
    DropBurst,
    /// Symmetrically isolate a specific node from all peers.
    PartitionNode(u32),
    /// Heal all active network partitions.
    HealPartitions,
    /// Deterministically crash and restart a specific node.
    CrashRestart(u32),
    /// Switch scheduler to ASPLOS '25 Selectively Uniform Random Walk (`URW`).
    UrwSchedule,
    /// Switch scheduler to randomized node-level PCT (`depth=3`).
    PctcpSchedule,
    /// Switch scheduler to OOPSLA '18 Partial Order Sampling (`POS`).
    PosSchedule,
    /// Switch scheduler to single-pass conflict-aware sleep-set heuristic (`DPOR`).
    DporSchedule,
    /// Switch scheduler to Coyote-style Tabular Q-Learning (`QL`).
    QlSchedule,
}

impl ExploreAction {
    fn label(&self) -> String {
        match self {
            Self::Normal => "normal".into(),
            Self::DropBurst => "drop_burst(25%)".into(),
            Self::PartitionNode(n) => format!("partition_node({n})"),
            Self::HealPartitions => "heal_partitions".into(),
            Self::CrashRestart(n) => format!("crash_restart({n})"),
            Self::UrwSchedule => "scheduler(urw)".into(),
            Self::PctcpSchedule => "scheduler(pctcp:d=3)".into(),
            Self::PosSchedule => "scheduler(pos)".into(),
            Self::DporSchedule => "scheduler(dpor)".into(),
            Self::QlSchedule => "scheduler(ql)".into(),
        }
    }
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
    /// Traversal strategy (`Bfs`, `Dfs`, or `Beam { width }`).
    pub strategy: ExploreStrategy,
    /// Maximum search depth (number of branching epochs).
    pub max_depth: usize,
    /// Number of distinct semantic fault/schedule actions explored per frontier state.
    pub branch_factor: usize,
    /// Discrete simulation steps executed per tree edge.
    pub stride_steps: u64,
    /// Hard cap on total states explored before stopping cleanly.
    pub max_states: usize,
    /// Hard cap on concurrently live frontier snapshots (`default: 2,048`).
    #[serde(default = "default_max_live_snapshots")]
    pub max_live_snapshots: usize,
    /// Hard cap on exact `PageHash` entries retained in `visited` (`default: 250,000`).
    #[serde(default = "default_max_visited_states")]
    pub max_visited_states: usize,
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
    /// Distinct semantic protocol states admitted into the BLAKE3 visited set.
    pub unique_states: usize,
    /// Duplicate protocol states pruned via [`SimCluster::protocol_state_hash`] deduplication.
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
    /// Human-readable sequence of semantic [`ExploreAction`] labels along the counterexample path.
    pub counterexample_actions: Vec<String>,
    /// Human-readable description of the violation (if found).
    pub violation_message: Option<String>,
}

fn build_full_semantic_actions(num_nodes: u32) -> Vec<ExploreAction> {
    let mut actions = vec![ExploreAction::Normal];
    // Round-robin partition faults across ALL nodes before adding crashes/cluster faults so
    // small `branch_factor` budgets (e.g. 4) exercise multiple distinct nodes instead of only Node(0).
    for n in 0..num_nodes {
        actions.push(ExploreAction::PartitionNode(n));
    }
    for n in 0..num_nodes {
        actions.push(ExploreAction::CrashRestart(n));
    }
    actions.extend([
        ExploreAction::DropBurst,
        ExploreAction::HealPartitions,
        ExploreAction::UrwSchedule,
        ExploreAction::PctcpSchedule,
        ExploreAction::PosSchedule,
        ExploreAction::DporSchedule,
        ExploreAction::QlSchedule,
    ]);
    actions
}

fn select_semantic_actions(
    full_actions: &[ExploreAction],
    branch_factor: usize,
    expansion_idx: usize,
) -> Vec<ExploreAction> {
    let limit = branch_factor.max(1);
    if full_actions.len() <= limit {
        return full_actions.to_vec();
    }
    if limit == 1 {
        return vec![full_actions[expansion_idx % full_actions.len()].clone()];
    }
    // Always preserve `Normal` in slot 0 and deterministically rotate the remaining fault/scheduler
    // window across frontier expansions so tail actions (crashes, heals, schedulers, high node IDs)
    // are systematically covered instead of permanently truncated away.
    let fault_pool = &full_actions[1..];
    let fault_slots = limit - 1;
    let offset = (expansion_idx.saturating_mul(fault_slots)) % fault_pool.len();
    let mut selected = Vec::with_capacity(limit);
    selected.push(full_actions[0].clone());
    for i in 0..fault_slots {
        selected.push(fault_pool[(offset + i) % fault_pool.len()].clone());
    }
    selected
}

#[cfg(test)]
fn build_semantic_actions(num_nodes: u32, branch_factor: usize) -> Vec<ExploreAction> {
    let full = build_full_semantic_actions(num_nodes);
    select_semantic_actions(&full, branch_factor, 0)
}

/// Runs explicit-state BFS/DFS model checking directly over compiled Wasm binaries using 4 KiB
/// CoW snapshots, explicit semantic fault/schedule branching, and canonical BLAKE3
/// [`SimCluster::protocol_state_hash`] deduplication.
///
/// Unlike native Rust model checkers (`Stateright`) that require rewriting the system into
/// `Clone + Hash + Eq` actor structs, this explorer hashes the canonical linear memory + globals +
/// partition matrix + lifecycles + pending wire messages of any compiled `.wasm` cluster
/// automatically and prunes isomorphic protocol states.
pub fn run_snapshot_tree_explorer<N, F>(
    cfg: &ExploreConfig,
    make_nodes: F,
) -> Result<ExploreReport, DetError>
where
    N: SimNode,
    F: Fn(Seed64, u32) -> Result<Vec<N>, DetError>,
{
    run_snapshot_tree_explorer_inner(cfg, make_nodes, SpinBitstate::new(128 * 1024))
        .map(|(rep, _)| rep)
}

fn run_snapshot_tree_explorer_inner<N, F>(
    cfg: &ExploreConfig,
    make_nodes: F,
    mut bitstate: SpinBitstate,
) -> Result<(ExploreReport, usize), DetError>
where
    N: SimNode,
    F: Fn(Seed64, u32) -> Result<Vec<N>, DetError>,
{
    let nodes = make_nodes(cfg.base_seed, cfg.num_nodes)?;
    let mut cluster = SimCluster::new(cfg.base_seed, nodes, cfg.chaos.clone(), cfg.bug_mode)?;

    let mut live_snapshots = 0usize;
    let mut peak_live_snapshots = 0usize;
    let take_snap = |cluster: &mut SimCluster<N>,
                     parent: Option<SnapshotId>,
                     live: &mut usize,
                     peak: &mut usize|
     -> Result<SnapshotId, DetError> {
        let (id, _) = cluster.snapshot(parent)?;
        *live += 1;
        if *live > *peak {
            *peak = *live;
        }
        Ok(id)
    };
    let release_snap = |cluster: &mut SimCluster<N>, id: SnapshotId, live: &mut usize| {
        if cluster.release_snapshot(id) {
            *live = live.saturating_sub(1);
        }
    };

    let root_id = take_snap(
        &mut cluster,
        None,
        &mut live_snapshots,
        &mut peak_live_snapshots,
    )?;
    let root_hash = cluster.protocol_state_hash(root_id).ok_or_else(|| {
        DetError::Simulation(format!(
            "missing root snapshot {:?} when computing protocol_state_hash",
            root_id
        ))
    })?;

    let max_visited = cfg.max_visited_states.max(1);
    let mut visited: BTreeSet<PageHash> = BTreeSet::new();
    visited.insert(root_hash);
    let mut unique_states = 1usize;
    let check_and_record_visited = |visited: &mut BTreeSet<PageHash>,
                                    bitstate: &mut detwasm_snap::SpinBitstate,
                                    unique_states: &mut usize,
                                    hash: PageHash,
                                    h128: u128|
     -> bool {
        if visited.contains(&hash) {
            return false;
        }
        if visited.len() < max_visited {
            visited.insert(hash);
            *unique_states += 1;
            true
        } else if bitstate.insert_and_check(h128) {
            *unique_states += 1;
            true
        } else {
            false
        }
    };

    let root_128 = u128::from_le_bytes(root_hash.0[0..16].try_into().unwrap());
    let _ = bitstate.insert_and_check(root_128);

    // Frontier entries: (snapshot_id, depth, branch_seed_path, action_labels)
    let mut frontier: VecDeque<(SnapshotId, usize, Vec<u64>, Vec<String>)> = VecDeque::new();
    frontier.push_back((root_id, 0, Vec::new(), Vec::new()));

    let full_actions = build_full_semantic_actions(cfg.num_nodes);
    let stride = cfg.stride_steps.max(1);
    let max_states = cfg.max_states.max(1);
    let max_live_snaps = cfg.max_live_snapshots.max(1);

    let mut states_explored = 0usize;
    let mut states_pruned = 0usize;
    let mut max_depth_reached = 0usize;
    let mut total_cow_restores = 0usize;
    let mut expansion_idx = 0usize;

    if let ExploreStrategy::Beam { width } = cfg.strategy {
        struct BeamCandidate {
            score: u64,
            hash: PageHash,
            snap_id: SnapshotId,
            depth: usize,
            path: Vec<u64>,
            actions: Vec<String>,
            cov_edges: Vec<u32>,
        }
        // Strictly enforce `live_snapshots <= max_live_snaps` at every instant:
        // while expanding each parent, `candidate_cap = max_live_snaps - (active_parents + 1)`
        // grows as parents are released so live snapshots (`active_parents + next_candidates + 1`)
        // never exceed `max_live_snaps` while still supporting up to `max_live_snaps - 2` beam width.
        let beam_width = width.max(1).min(max_live_snaps.saturating_sub(1).max(1));
        let mut current_level: VecDeque<(SnapshotId, usize, Vec<u64>, Vec<String>)> = frontier;
        let mut seen_cov_edges: BTreeSet<u32> = BTreeSet::new();

        while !current_level.is_empty() && states_explored < max_states {
            let mut next_candidates: Vec<BeamCandidate> = Vec::new();

            while let Some((snap_id, depth, path, action_path)) = current_level.pop_front() {
                if depth >= cfg.max_depth || states_explored >= max_states {
                    release_snap(&mut cluster, snap_id, &mut live_snapshots);
                    continue;
                }
                let node_actions =
                    select_semantic_actions(&full_actions, cfg.branch_factor, expansion_idx);
                expansion_idx = expansion_idx.saturating_add(1);

                for (b, action) in node_actions.iter().enumerate() {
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

                    let mut edge_chaos = cfg.chaos.clone();
                    match action {
                        ExploreAction::Normal => {}
                        ExploreAction::DropBurst => {
                            edge_chaos.drop_prob_ppm = edge_chaos.drop_prob_ppm.max(250_000);
                        }
                        ExploreAction::PartitionNode(_)
                        | ExploreAction::HealPartitions
                        | ExploreAction::CrashRestart(_) => {}
                        ExploreAction::UrwSchedule => {
                            edge_chaos.scheduler = SchedulerMode::Urw { window_ms: 50 };
                        }
                        ExploreAction::PctcpSchedule => {
                            edge_chaos.scheduler = SchedulerMode::Pctcp {
                                depth: 3,
                                window_ms: 50,
                            };
                        }
                        ExploreAction::PosSchedule => {
                            edge_chaos.scheduler = SchedulerMode::Pos { window_ms: 50 };
                        }
                        ExploreAction::DporSchedule => {
                            edge_chaos.scheduler = SchedulerMode::Dpor { window_ms: 50 };
                        }
                        ExploreAction::QlSchedule => {
                            edge_chaos.scheduler = SchedulerMode::Ql { window_ms: 50 };
                        }
                    }
                    cluster.fork_branch(Seed64(branch_seed_val), edge_chaos);
                    match action {
                        ExploreAction::PartitionNode(n) => cluster.isolate_node_now(NodeId(*n)),
                        ExploreAction::HealPartitions => cluster.heal_all_partitions_now(),
                        ExploreAction::CrashRestart(n) => {
                            cluster.schedule_crash_now(NodeId(*n), 25)
                        }
                        _ => {}
                    }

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
                    let mut next_actions = action_path.clone();
                    next_actions.push(action.label());

                    if let Some(msg) = violated {
                        for cand in next_candidates {
                            release_snap(&mut cluster, cand.snap_id, &mut live_snapshots);
                        }
                        for (rem_sid, _, _, _) in current_level {
                            release_snap(&mut cluster, rem_sid, &mut live_snapshots);
                        }
                        release_snap(&mut cluster, snap_id, &mut live_snapshots);
                        return Ok((
                            ExploreReport {
                                strategy: cfg.strategy,
                                states_explored,
                                unique_states,
                                states_pruned,
                                max_depth_reached,
                                total_cow_restores,
                                counterexample_found: true,
                                counterexample_depth: Some(next_depth),
                                counterexample_branch_seeds: next_path,
                                counterexample_actions: next_actions,
                                violation_message: Some(msg),
                            },
                            peak_live_snapshots,
                        ));
                    }

                    // Reserve 1 slot for the transient `child_id` snapshot so live snapshots
                    // (`active_parents + next_candidates.len() + 1`) NEVER exceed `max_live_snaps`.
                    let active_parents = current_level.len() + 1;
                    let avail = max_live_snaps.saturating_sub(active_parents);
                    // Reserve 1 transient slot for top-K replacement whenever headroom >= 2;
                    // when avail == 1 (e.g. max_live_snapshots == 2), allow 1 child to advance.
                    let candidate_cap = if avail >= 2 { avail - 1 } else { avail }.min(beam_width);
                    if active_parents + next_candidates.len() + 1 > max_live_snaps {
                        if next_depth < cfg.max_depth {
                            states_pruned += 1;
                        }
                        continue;
                    }

                    let child_id = take_snap(
                        &mut cluster,
                        Some(snap_id),
                        &mut live_snapshots,
                        &mut peak_live_snapshots,
                    )?;
                    let child_hash = cluster.protocol_state_hash(child_id).ok_or_else(|| {
                        DetError::Simulation(format!(
                            "missing child snapshot {:?} when computing protocol_state_hash",
                            child_id
                        ))
                    })?;
                    let child_128 = u128::from_le_bytes(child_hash.0[0..16].try_into().unwrap());
                    if check_and_record_visited(
                        &mut visited,
                        &mut bitstate,
                        &mut unique_states,
                        child_hash,
                        child_128,
                    ) {
                        if next_depth < cfg.max_depth && candidate_cap > 0 {
                            // Deterministic beam score: read-only check against `seen_cov_edges`
                            // so rejected/evicted candidates never pollute coverage novelty.
                            let new_edges = cluster
                                .cov_edges
                                .iter()
                                .filter(|e| !seen_cov_edges.contains(e))
                                .count() as u64;
                            let score = new_edges
                                .saturating_mul(100)
                                .saturating_add(10)
                                .saturating_add(cluster.hb_novelty.len() as u64)
                                .saturating_add(1);
                            let cand = BeamCandidate {
                                score,
                                hash: child_hash,
                                snap_id: child_id,
                                depth: next_depth,
                                path: next_path,
                                actions: next_actions,
                                cov_edges: cluster.cov_edges.iter().copied().collect(),
                            };
                            if next_candidates.len() < candidate_cap {
                                next_candidates.push(cand);
                            } else {
                                // Online top-K replacement: immediately release the worst snapshot
                                // so `next_candidates.len()` never spikes above `candidate_cap`.
                                let worst_idx = next_candidates
                                    .iter()
                                    .enumerate()
                                    .min_by(|(_, a), (_, b)| {
                                        a.score.cmp(&b.score).then_with(|| b.hash.0.cmp(&a.hash.0))
                                    })
                                    .map(|(idx, _)| idx);
                                if let Some(widx) = worst_idx {
                                    let is_better = (cand.score > next_candidates[widx].score)
                                        || (cand.score == next_candidates[widx].score
                                            && cand.hash.0 < next_candidates[widx].hash.0);
                                    if is_better {
                                        let evicted =
                                            std::mem::replace(&mut next_candidates[widx], cand);
                                        release_snap(
                                            &mut cluster,
                                            evicted.snap_id,
                                            &mut live_snapshots,
                                        );
                                        states_pruned += 1;
                                    } else {
                                        release_snap(
                                            &mut cluster,
                                            cand.snap_id,
                                            &mut live_snapshots,
                                        );
                                        states_pruned += 1;
                                    }
                                } else {
                                    release_snap(&mut cluster, cand.snap_id, &mut live_snapshots);
                                    states_pruned += 1;
                                }
                            }
                        } else {
                            if next_depth < cfg.max_depth {
                                states_pruned += 1;
                            }
                            release_snap(&mut cluster, child_id, &mut live_snapshots);
                        }
                    } else {
                        states_pruned += 1;
                        release_snap(&mut cluster, child_id, &mut live_snapshots);
                    }
                }
                release_snap(&mut cluster, snap_id, &mut live_snapshots);
            }

            // Order surviving beam candidates deterministically for the next level.
            next_candidates
                .sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.hash.0.cmp(&b.hash.0)));
            for cand in next_candidates {
                seen_cov_edges.extend(cand.cov_edges);
                current_level.push_back((cand.snap_id, cand.depth, cand.path, cand.actions));
            }
        }
        for (sid, _, _, _) in current_level {
            release_snap(&mut cluster, sid, &mut live_snapshots);
        }

        return Ok((
            ExploreReport {
                strategy: cfg.strategy,
                states_explored,
                unique_states,
                states_pruned,
                max_depth_reached,
                total_cow_restores,
                counterexample_found: false,
                counterexample_depth: None,
                counterexample_branch_seeds: Vec::new(),
                counterexample_actions: Vec::new(),
                violation_message: None,
            },
            peak_live_snapshots,
        ));
    }

    while states_explored < max_states {
        let next_item = match cfg.strategy {
            ExploreStrategy::Bfs => frontier.pop_front(),
            ExploreStrategy::Dfs => frontier.pop_back(),
            ExploreStrategy::Beam { .. } => unreachable!(),
        };
        let Some((snap_id, depth, path, action_path)) = next_item else {
            break;
        };
        if depth >= cfg.max_depth {
            release_snap(&mut cluster, snap_id, &mut live_snapshots);
            continue;
        }

        let node_actions = select_semantic_actions(&full_actions, cfg.branch_factor, expansion_idx);
        expansion_idx = expansion_idx.saturating_add(1);

        for (b, action) in node_actions.iter().enumerate() {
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

            let mut edge_chaos = cfg.chaos.clone();
            match action {
                ExploreAction::Normal => {}
                ExploreAction::DropBurst => {
                    edge_chaos.drop_prob_ppm = edge_chaos.drop_prob_ppm.max(250_000);
                }
                ExploreAction::PartitionNode(_)
                | ExploreAction::HealPartitions
                | ExploreAction::CrashRestart(_) => {}
                ExploreAction::UrwSchedule => {
                    edge_chaos.scheduler = SchedulerMode::Urw { window_ms: 50 };
                }
                ExploreAction::PctcpSchedule => {
                    edge_chaos.scheduler = SchedulerMode::Pctcp {
                        depth: 3,
                        window_ms: 50,
                    };
                }
                ExploreAction::PosSchedule => {
                    edge_chaos.scheduler = SchedulerMode::Pos { window_ms: 50 };
                }
                ExploreAction::DporSchedule => {
                    edge_chaos.scheduler = SchedulerMode::Dpor { window_ms: 50 };
                }
                ExploreAction::QlSchedule => {
                    edge_chaos.scheduler = SchedulerMode::Ql { window_ms: 50 };
                }
            }
            cluster.fork_branch(Seed64(branch_seed_val), edge_chaos);

            match action {
                ExploreAction::PartitionNode(n) => cluster.isolate_node_now(NodeId(*n)),
                ExploreAction::HealPartitions => cluster.heal_all_partitions_now(),
                ExploreAction::CrashRestart(n) => cluster.schedule_crash_now(NodeId(*n), 25),
                _ => {}
            }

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
            let mut next_actions = action_path.clone();
            next_actions.push(action.label());

            if let Some(msg) = violated {
                for (fid, _, _, _) in frontier {
                    release_snap(&mut cluster, fid, &mut live_snapshots);
                }
                release_snap(&mut cluster, snap_id, &mut live_snapshots);
                return Ok((
                    ExploreReport {
                        strategy: cfg.strategy,
                        states_explored,
                        unique_states,
                        states_pruned,
                        max_depth_reached,
                        total_cow_restores,
                        counterexample_found: true,
                        counterexample_depth: Some(next_depth),
                        counterexample_branch_seeds: next_path,
                        counterexample_actions: next_actions,
                        violation_message: Some(msg),
                    },
                    peak_live_snapshots,
                ));
            }

            if frontier.len() + 2 > max_live_snaps {
                if next_depth < cfg.max_depth {
                    states_pruned += 1;
                }
                continue;
            }
            let child_id = take_snap(
                &mut cluster,
                Some(snap_id),
                &mut live_snapshots,
                &mut peak_live_snapshots,
            )?;
            let child_hash = cluster.protocol_state_hash(child_id).ok_or_else(|| {
                DetError::Simulation(format!(
                    "missing child snapshot {:?} when computing protocol_state_hash",
                    child_id
                ))
            })?;
            let child_128 = u128::from_le_bytes(child_hash.0[0..16].try_into().unwrap());
            // Below `max_visited_states`, exact `visited` deduplication guarantees lossless
            // completeness even if `SpinBitstate` is saturated; once `visited` reaches its cap,
            // fall back cleanly to `SpinBitstate` so memory stays strictly bounded.
            if check_and_record_visited(
                &mut visited,
                &mut bitstate,
                &mut unique_states,
                child_hash,
                child_128,
            ) {
                // Account for `snap_id` + `child_id` currently held alongside `frontier`.
                let max_frontier_len = max_live_snaps.saturating_sub(2);
                if next_depth < cfg.max_depth && frontier.len() < max_frontier_len {
                    frontier.push_back((child_id, next_depth, next_path, next_actions));
                } else {
                    if next_depth < cfg.max_depth {
                        states_pruned += 1;
                    }
                    release_snap(&mut cluster, child_id, &mut live_snapshots);
                }
            } else {
                states_pruned += 1;
                release_snap(&mut cluster, child_id, &mut live_snapshots);
            }
        }
        release_snap(&mut cluster, snap_id, &mut live_snapshots);
    }

    for (fid, _, _, _) in frontier {
        release_snap(&mut cluster, fid, &mut live_snapshots);
    }

    Ok((
        ExploreReport {
            strategy: cfg.strategy,
            states_explored,
            unique_states,
            states_pruned,
            max_depth_reached,
            total_cow_restores,
            counterexample_found: false,
            counterexample_depth: None,
            counterexample_branch_seeds: Vec::new(),
            counterexample_actions: Vec::new(),
            violation_message: None,
        },
        peak_live_snapshots,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_sim::{HostOutbox, NetMessage};
    use detwasm_snap::{NodeSnapshot, PageTree};
    use detwasm_types::{DetRng, DetVal, IncarnationId, SimTimeNs, StepOutcome};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    /// Minimal deterministic mock node used to verify protocol-state deduplication, BFS
    /// shortest-path counterexamples, and binary-search counterfactual blame refinement.
    struct MockProtocolNode {
        id: NodeId,
        inc: IncarnationId,
        rng: DetRng,
        /// When `saturate_at` is `Some(k)`, counter stops changing after `k` ticks so different
        /// fault branches converge to isomorphic protocol states.
        saturate_at: Option<u32>,
        /// When `fail_on_tick` is `Some(t)`, emits a split-brain commit violation on tick `t`.
        fail_on_tick: Option<u32>,
        ticks: u32,
    }

    impl MockProtocolNode {
        fn new(
            id: NodeId,
            rng: DetRng,
            saturate_at: Option<u32>,
            fail_on_tick: Option<u32>,
        ) -> Self {
            Self {
                id,
                inc: IncarnationId(0),
                rng,
                saturate_at,
                fail_on_tick,
                ticks: 0,
            }
        }
    }

    impl SimNode for MockProtocolNode {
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
            if let Some(cap) = self.saturate_at {
                if self.ticks < cap {
                    self.ticks += 1;
                }
            } else {
                self.ticks += 1;
            }
            if let Some(ft) = self.fail_on_tick
                && self.id.0 == 0
                && self.ticks == ft
            {
                // Commit stale term after higher term on same key -> triggers deterministic violation.
                out.commits.push((10, 1, 100));
                out.commits.push((5, 1, 200));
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
            self.ticks = 0;
            Ok(())
        }
        fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
            let mut page = [0u8; 4096];
            page[0..4].copy_from_slice(&self.ticks.to_le_bytes());
            let tree = PageTree::empty(4096).apply_dirty_batch(4096, &[(0, Some(Arc::new(page)))]);
            let mut globals = BTreeMap::new();
            globals.insert("ticks".into(), DetVal::I32(self.ticks as i32));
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
                1,
            ))
        }
        fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
            self.inc = snap.incarnation;
            self.rng = DetRng::restore(&snap.rng);
            if let Some(DetVal::I32(v)) = snap.globals.get("ticks") {
                self.ticks = *v as u32;
            }
            Ok(1)
        }
    }

    #[test]
    fn explore_prunes_isomorphic_protocol_states_via_protocol_state_hash() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let cfg = ExploreConfig {
            base_seed: Seed64(7),
            num_nodes: 2,
            bug_mode: 0,
            strategy: ExploreStrategy::Bfs,
            max_depth: 3,
            branch_factor: 4,
            stride_steps: 4,
            max_states: 40,
            max_live_snapshots: DEFAULT_MAX_LIVE_SNAPSHOTS,
            max_visited_states: DEFAULT_MAX_VISITED_STATES,
            chaos,
        };
        let report = run_snapshot_tree_explorer(&cfg, |s, n| {
            Ok((0..n)
                .map(|i| {
                    MockProtocolNode::new(
                        NodeId(i),
                        s.derive_node_rng(NodeId(i), IncarnationId(0)),
                        Some(1),
                        None,
                    )
                })
                .collect())
        })
        .unwrap();
        assert!(!report.counterexample_found);
        assert!(
            report.states_pruned > 0,
            "protocol_state_hash must prune isomorphic protocol states (got pruned=0, explored={})",
            report.states_explored
        );
    }

    #[test]
    fn explore_bfs_finds_minimum_depth_counterexample_with_semantic_actions() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let cfg = ExploreConfig {
            base_seed: Seed64(11),
            num_nodes: 2,
            bug_mode: 1,
            strategy: ExploreStrategy::Bfs,
            max_depth: 5,
            branch_factor: 3,
            stride_steps: 5,
            max_states: 50,
            max_live_snapshots: DEFAULT_MAX_LIVE_SNAPSHOTS,
            max_visited_states: DEFAULT_MAX_VISITED_STATES,
            chaos,
        };
        let report = run_snapshot_tree_explorer(&cfg, |s, n| {
            Ok((0..n)
                .map(|i| {
                    MockProtocolNode::new(
                        NodeId(i),
                        s.derive_node_rng(NodeId(i), IncarnationId(0)),
                        None,
                        Some(3),
                    )
                })
                .collect())
        })
        .unwrap();
        assert!(report.counterexample_found);
        assert_eq!(report.counterexample_depth, Some(1));
        assert_eq!(report.counterexample_actions.len(), 1);
        assert!(report.violation_message.is_some());
    }

    #[test]
    fn blame_binary_refines_window_captures_trace_events_and_exports_svg_html() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let cfg = BlameConfig {
            failing_seed: Seed64(3),
            num_nodes: 2,
            max_steps: 40,
            bug_mode: 1,
            checkpoints: 4,
            branches_per_checkpoint: 2,
            chaos,
        };
        let report = run_counterfactual_blame(&cfg, |s, n| {
            Ok((0..n)
                .map(|i| {
                    MockProtocolNode::new(
                        NodeId(i),
                        s.derive_node_rng(NodeId(i), IncarnationId(0)),
                        None,
                        Some(5),
                    )
                })
                .collect())
        })
        .unwrap();
        assert!(report.baseline_failed);
        assert!(
            report
                .causal_jump_to_step
                .saturating_sub(report.causal_jump_from_step)
                <= 2,
            "binary search must refine causal window to <= 2 steps, got [{}..{}]",
            report.causal_jump_from_step,
            report.causal_jump_to_step
        );
        let html = export_blame_html_report(&report);
        assert!(html.contains("<svg"));
        assert!(html.contains("Counterfactual Causality Report"));
    }

    #[test]
    fn semantic_actions_round_robin_covers_multiple_nodes_for_small_branch_factor() {
        let actions = build_semantic_actions(3, 4);
        assert_eq!(actions.len(), 4);
        assert!(actions.contains(&ExploreAction::PartitionNode(0)));
        assert!(actions.contains(&ExploreAction::PartitionNode(1)));
        assert!(actions.contains(&ExploreAction::PartitionNode(2)));
    }

    #[test]
    fn explore_beam_search_bounds_frontier_and_finds_deep_counterexample() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let cfg = ExploreConfig {
            base_seed: Seed64(19),
            num_nodes: 2,
            bug_mode: 1,
            strategy: ExploreStrategy::Beam { width: 2 },
            max_depth: 6,
            branch_factor: 4,
            stride_steps: 2,
            max_states: 64,
            max_live_snapshots: 4,
            max_visited_states: DEFAULT_MAX_VISITED_STATES,
            chaos,
        };
        let report = run_snapshot_tree_explorer(&cfg, |s, n| {
            Ok((0..n)
                .map(|i| {
                    MockProtocolNode::new(
                        NodeId(i),
                        s.derive_node_rng(NodeId(i), IncarnationId(0)),
                        None,
                        Some(4),
                    )
                })
                .collect())
        })
        .unwrap();
        assert!(report.counterexample_found);
        assert_eq!(report.strategy, ExploreStrategy::Beam { width: 2 });
        assert!(report.max_depth_reached <= 6);
    }

    #[test]
    fn braid_eviction_aligns_with_initial_stride_instead_of_degenerating_to_fifo() {
        // Captured checkpoints at stride=10: [0, 20, 30, 40, 50, 60] with budget=5.
        // braid_recency_keep_steps(6, 5) keeps stride indices {0, 2, 4, 5, 6} => steps {0, 20, 40, 50, 60},
        // so step 30 (index 2) — NOT step 20 (index 1, FIFO) — must be evicted!
        let captured: Vec<(u64, u32, PageHash, usize)> = [0u64, 20, 30, 40, 50, 60]
            .into_iter()
            .enumerate()
            .map(|(i, st)| (st, i as u32, PageHash::ZERO, 0))
            .collect();
        let evict_pos = braid_evict_index(&captured, 60, 10, 5).expect("must evict");
        assert_eq!(
            captured[evict_pos].0, 30,
            "stride-aligned Braid eviction must evict step 30 rather than FIFO step 20"
        );
    }

    #[test]
    fn semantic_action_rotation_covers_all_fault_and_scheduler_kinds() {
        let full = build_full_semantic_actions(4);
        let mut seen = Vec::new();
        for exp in 0..8 {
            for act in select_semantic_actions(&full, 4, exp) {
                if !seen.contains(&act) {
                    seen.push(act);
                }
            }
        }
        assert_eq!(
            seen.len(),
            full.len(),
            "rotating selection must cover every semantic action across expansions"
        );
        assert!(seen.contains(&ExploreAction::CrashRestart(3)));
        assert!(seen.contains(&ExploreAction::HealPartitions));
        assert!(seen.contains(&ExploreAction::PctcpSchedule));
    }

    #[test]
    fn explore_beam_respects_max_live_snapshots_under_large_branching() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let cfg = ExploreConfig {
            base_seed: Seed64(23),
            num_nodes: 3,
            bug_mode: 0,
            strategy: ExploreStrategy::Beam { width: 8 },
            max_depth: 4,
            branch_factor: 6,
            stride_steps: 2,
            max_states: 80,
            max_live_snapshots: 5,
            max_visited_states: DEFAULT_MAX_VISITED_STATES,
            chaos,
        };
        let report = run_snapshot_tree_explorer(&cfg, |s, n| {
            Ok((0..n)
                .map(|i| {
                    MockProtocolNode::new(
                        NodeId(i),
                        s.derive_node_rng(NodeId(i), IncarnationId(0)),
                        None,
                        None,
                    )
                })
                .collect())
        })
        .unwrap();
        assert!(!report.counterexample_found);
        assert!(report.states_explored > 0);
        assert!(report.states_pruned > 0);
    }

    #[test]
    fn explore_beam_never_exceeds_max_live_snapshots_including_transient_child() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        for max_live in [1usize, 2, 3, 4, 5] {
            let cfg = ExploreConfig {
                base_seed: Seed64(31),
                num_nodes: 3,
                bug_mode: 0,
                strategy: ExploreStrategy::Beam { width: 8 },
                max_depth: 4,
                branch_factor: 6,
                stride_steps: 2,
                max_states: 64,
                max_live_snapshots: max_live,
                max_visited_states: DEFAULT_MAX_VISITED_STATES,
                chaos: chaos.clone(),
            };
            let (_rep, peak_live) = run_snapshot_tree_explorer_inner(
                &cfg,
                |s, n| {
                    Ok((0..n)
                        .map(|i| {
                            MockProtocolNode::new(
                                NodeId(i),
                                s.derive_node_rng(NodeId(i), IncarnationId(0)),
                                None,
                                None,
                            )
                        })
                        .collect())
                },
                SpinBitstate::new(128 * 1024),
            )
            .unwrap();
            assert!(
                peak_live <= max_live,
                "Beam mode breached max_live_snapshots={max_live} with peak_live={peak_live}"
            );
        }
    }

    #[test]
    fn explore_bfs_and_dfs_preserve_exact_completeness_under_saturated_spin_bitstate() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        for strategy in [ExploreStrategy::Bfs, ExploreStrategy::Dfs] {
            let cfg = ExploreConfig {
                base_seed: Seed64(41),
                num_nodes: 2,
                bug_mode: 0,
                strategy,
                max_depth: 4,
                branch_factor: 4,
                stride_steps: 2,
                max_states: 40,
                max_live_snapshots: 32,
                max_visited_states: DEFAULT_MAX_VISITED_STATES,
                chaos: chaos.clone(),
            };
            let (full_rep, _) = run_snapshot_tree_explorer_inner(
                &cfg,
                |s, n| {
                    Ok((0..n)
                        .map(|i| {
                            MockProtocolNode::new(
                                NodeId(i),
                                s.derive_node_rng(NodeId(i), IncarnationId(0)),
                                None,
                                None,
                            )
                        })
                        .collect())
                },
                SpinBitstate::new(128 * 1024),
            )
            .unwrap();
            // Pre-saturate a 1 KiB SpinBitstate so `insert_and_check` returns `false` on child
            // states. If BFS/DFS honors the return value, it must prune them instead of enqueuing.
            let mut saturated = SpinBitstate::new(1024);
            for k in 0u128..20_000 {
                let _ = saturated.insert_and_check(k.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            }
            let (tiny_rep, _) = run_snapshot_tree_explorer_inner(
                &cfg,
                |s, n| {
                    Ok((0..n)
                        .map(|i| {
                            MockProtocolNode::new(
                                NodeId(i),
                                s.derive_node_rng(NodeId(i), IncarnationId(0)),
                                None,
                                None,
                            )
                        })
                        .collect())
                },
                saturated,
            )
            .unwrap();
            assert_eq!(
                tiny_rep.states_explored, full_rep.states_explored,
                "{strategy:?} must not drop unseen states on saturated SpinBitstate collisions"
            );
        }
    }

    #[test]
    fn evict_captured_slot_enforces_num_ckpts_ceiling_before_failure_checkpoint() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        for num_ckpts in [2usize, 3, 4] {
            let nodes: Vec<MockProtocolNode> = (0..2)
                .map(|i| {
                    MockProtocolNode::new(
                        NodeId(i),
                        Seed64(77).derive_node_rng(NodeId(i), IncarnationId(0)),
                        None,
                        None,
                    )
                })
                .collect();
            let mut cluster = SimCluster::new(Seed64(77), nodes, chaos.clone(), 0).unwrap();
            let mut captured: Vec<(u64, SnapshotId, PageHash, usize)> = Vec::new();
            let (root_id, _) = cluster.snapshot(None).unwrap();
            let root_hash = cluster.snapshots.get(root_id).unwrap().cluster_hash;
            captured.push((0, root_id, root_hash, 0));

            let stride = 2u64;
            for step in 1..=12u64 {
                cluster.step_once().unwrap();
                if step % stride == 0 {
                    evict_captured_slot(&mut captured, &mut cluster, step, stride, num_ckpts);
                    let parent = captured.last().map(|c| c.1);
                    let (sid, _) = cluster.snapshot(parent).unwrap();
                    let h = cluster.snapshots.get(sid).unwrap().cluster_hash;
                    captured.push((step, sid, h, 0));
                    assert!(
                        captured.len() <= num_ckpts,
                        "periodic checkpoint exceeded num_ckpts={num_ckpts}: len={}",
                        captured.len()
                    );
                }
            }

            // Simulate pushing a failure checkpoint when `captured` is already at capacity.
            assert_eq!(captured.len(), num_ckpts);
            let fail_step = 13u64;
            evict_captured_slot(&mut captured, &mut cluster, fail_step, stride, num_ckpts);
            assert!(captured.len() < num_ckpts);
            let parent = captured.last().map(|c| c.1);
            let (fail_sid, _) = cluster.snapshot(parent).unwrap();
            let fail_h = cluster.snapshots.get(fail_sid).unwrap().cluster_hash;
            captured.push((fail_step, fail_sid, fail_h, 0));
            assert_eq!(
                captured.len(),
                num_ckpts,
                "retained checkpoints after failure push must not exceed num_ckpts={num_ckpts}"
            );
            assert_eq!(
                captured[0].0, 0,
                "root checkpoint at step 0 must be preserved"
            );
            assert_eq!(
                captured.last().unwrap().0,
                fail_step,
                "failure checkpoint must be retained"
            );
            assert!(
                cluster.snapshots.len() <= num_ckpts,
                "live snapshot store count ({}) must not exceed num_ckpts ({num_ckpts})",
                cluster.snapshots.len()
            );
        }
    }
}
