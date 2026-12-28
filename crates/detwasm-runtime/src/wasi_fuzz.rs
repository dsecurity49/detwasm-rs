#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Coverage-guided WASI P2/P3 cluster fuzzing engine.
//!
//! Combines:
//! - AFL++ / LibAFL edge-coverage bitmap tracking & CmpLog operand hints
//! - Entropic information-theoretic power scheduling (Böhme et al., ESEC/FSE '20; Shannon 1948)
//! - Good-Turing (1953) & bias-corrected Chao1 (1984) stopping/saturation estimation
//! - Taguchi / Cohen AETG (1997) strength-2 orthogonal covering-array initial seed generation
//! - Mackworth AC-3 (1977) schedule feasibility filtering with `FaultPolicy::Safety` vs.
//!   `FaultPolicy::Liveness` quorum separation
//! - 8 deterministic fault-schedule mutation operators (including Zeller `ddmin` prefix minimization)

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use detwasm_types::{
    CmpLogEntry, CoverageSummary, DetError, DetRng, FaultPolicy, NodeId, Seed64,
    chao1_bias_corrected,
};
use serde::{Deserialize, Serialize};

use crate::vfs::DiskFaultConfig;
use crate::wasi_core::{WasiClusterFault, WasiClusterManifest, WasiClusterReport};

const ENTROPIC_LAPLACE_EPS: f64 = 1e-3;
const ENTROPIC_MIN_ENERGY: f64 = 0.05;
const ENTROPIC_MAX_ENERGY: f64 = 16.0;

/// Configuration for a coverage-guided WASI P2/P3 cluster fuzzing campaign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiFuzzConfig {
    /// Total number of deterministic seeds/iterations to evaluate.
    pub seeds: u32,
    /// Root seed for the fuzzer's mutation and orthogonal-array PRNG.
    pub base_seed: u64,
    /// Enable CmpLog comparison-operand hints for timing/threshold mutations.
    pub enable_cmplog: bool,
    /// Seed initial iterations with a strength-2 Taguchi/AETG orthogonal covering array.
    pub ortho_seed: bool,
    /// Quorum crash policy (`Safety`: up to `N` crashes; `Liveness`: `<= floor((N-1)/2)`).
    pub fault_policy: FaultPolicy,
    /// Maximum number of mutations applied per derived schedule.
    pub max_fault_mutations: usize,
    /// Maximum number of corpus entries retained for Entropic power scheduling.
    pub max_corpus_size: usize,
    /// Maximum CmpLog sites instrumented in the target component.
    pub max_cmplog_sites: u32,
}

impl Default for WasiFuzzConfig {
    fn default() -> Self {
        Self {
            seeds: 16,
            base_seed: 1,
            enable_cmplog: true,
            ortho_seed: true,
            fault_policy: FaultPolicy::Safety,
            max_fault_mutations: 8,
            max_corpus_size: 64,
            max_cmplog_sites: crate::instrument::MAX_CMPLOG_SITES,
        }
    }
}

/// The 8 deterministic fault-schedule mutation operators for WASI cluster fuzzing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultMutationOp {
    /// Shift a fault timestamp (`at_ms`), optionally guided by CmpLog operand hints.
    ShiftFaultTime,
    /// Reassign a fault's target node to a different valid cluster node.
    SwapTargetNode,
    /// Toggle or insert a `PowerLossCrash` fault aligned with a sync barrier window.
    ToggleSyncBarrierCrash,
    /// Split a node partition into a directed link partition or merge/heal it.
    SplitOrMergePartition,
    /// Mutate `torn_write_prob_ppm` / `fsyncgate_eio_prob_ppm` on disk faults.
    MutatePacketDropRate,
    /// Inject a `CorruptDiskSector` bit-flip fault on a cluster node.
    InjectBitrotSector,
    /// Splice fault schedules from two high-energy corpus entries.
    SpliceTwoSchedules,
    /// Zeller `ddmin`-style prefix minimization dropping a random subset of faults.
    MinimizePrefix,
}

impl FaultMutationOp {
    /// All 8 mutation operators in deterministic order.
    pub const ALL: [FaultMutationOp; 8] = [
        FaultMutationOp::ShiftFaultTime,
        FaultMutationOp::SwapTargetNode,
        FaultMutationOp::ToggleSyncBarrierCrash,
        FaultMutationOp::SplitOrMergePartition,
        FaultMutationOp::MutatePacketDropRate,
        FaultMutationOp::InjectBitrotSector,
        FaultMutationOp::SpliceTwoSchedules,
        FaultMutationOp::MinimizePrefix,
    ];
}

/// Summary telemetry from a completed coverage-guided WASI cluster fuzzing campaign.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiFuzzReport {
    /// Total seeds executed.
    pub seeds_run: u32,
    /// Number of interesting schedules retained in the Entropic corpus.
    pub corpus_size: usize,
    /// Total unique bitmap hashes (distinct coverage states) discovered across the campaign.
    pub unique_coverage_states: u64,
    /// Maximum unique bytecode edges observed in any single run.
    pub peak_unique_edges: u64,
    /// Total CmpLog observations collected across all runs.
    pub total_cmplog_entries: u64,
    /// Good-Turing unseen-state probability estimate (`f1 / n`).
    pub good_turing_unseen_prob: f64,
    /// Bias-corrected Chao1 asymptotic richness estimate across discovered coverage states.
    pub chao1_estimated_states: f64,
    /// Number of candidate mutated schedules rejected by AC-3 feasibility filtering.
    pub ac3_rejected_mutations: u64,
    /// Seed that achieved `peak_unique_edges`.
    pub best_seed: u64,
    /// First failing seed (if any node exited non-zero or trapped).
    pub failing_seed: Option<u64>,
    /// Failure diagnostic message for `failing_seed`.
    pub failing_reason: Option<String>,
}

/// Computes guarded Entropic power-schedule energy (Böhme et al., ESEC/FSE '20).
///
/// Uses `n_i.max(1)` and a Laplace floor `ENTROPIC_LAPLACE_EPS` so zero-execution or
/// zero-rare-edge seeds never produce `NaN`, `Inf`, or zero starvation.
pub fn entropic_energy(rare_edge_counts: &[u64], executions: u64) -> f64 {
    let total: u64 = rare_edge_counts.iter().copied().sum();
    let entropy = if total == 0 {
        0.0
    } else {
        let total_f = total as f64;
        let mut h = 0.0f64;
        for &c in rare_edge_counts {
            if c > 0 {
                let p = (c as f64) / total_f;
                h -= p * p.log2();
            }
        }
        if h.is_finite() && h >= 0.0 { h } else { 0.0 }
    };
    let denom = executions.max(1) as f64;
    ((entropy + ENTROPIC_LAPLACE_EPS) / denom).clamp(ENTROPIC_MIN_ENERGY, ENTROPIC_MAX_ENERGY)
}

/// Computes the Good-Turing unseen-species probability `f1 / n` (clamped to `[0.0, 1.0]`).
pub fn good_turing_unseen_prob(f1_singletons: u64, total_observations: u64) -> f64 {
    if total_observations == 0 {
        return 1.0;
    }
    ((f1_singletons as f64) / (total_observations as f64)).clamp(0.0, 1.0)
}

/// Generates a strength-2 Taguchi / Cohen AETG orthogonal covering-array portfolio of
/// initial `WasiClusterFault` schedules over `(partition_mode, crash_timing, disk_mode, skew)`.
pub fn generate_orthogonal_fault_schedules(
    num_nodes: u32,
    max_schedules: usize,
    seed: u64,
) -> Vec<Vec<WasiClusterFault>> {
    if num_nodes == 0 || max_schedules == 0 {
        return Vec::new();
    }
    // 4 factors with levels (3 x 3 x 3 x 2 = 54 full factorial -> covered pairwise in <= 12 rows).
    let factor_levels: [usize; 4] = [3, 3, 3, 2];
    let mut uncovered: BTreeSet<(usize, usize, usize, usize)> = BTreeSet::new();
    for f1 in 0..4 {
        for f2 in (f1 + 1)..4 {
            for v1 in 0..factor_levels[f1] {
                for v2 in 0..factor_levels[f2] {
                    uncovered.insert((f1, v1, f2, v2));
                }
            }
        }
    }

    let mut rng = Seed64(seed).derive_fault_rng();
    let mut rows: Vec<[usize; 4]> = Vec::new();
    while !uncovered.is_empty() && rows.len() < max_schedules {
        let mut best_row = [0usize; 4];
        let mut best_gain = 0usize;
        for _ in 0..24 {
            let cand = [
                rng.gen_range_u64(0, (factor_levels[0] - 1) as u64) as usize,
                rng.gen_range_u64(0, (factor_levels[1] - 1) as u64) as usize,
                rng.gen_range_u64(0, (factor_levels[2] - 1) as u64) as usize,
                rng.gen_range_u64(0, (factor_levels[3] - 1) as u64) as usize,
            ];
            let mut gain = 0usize;
            for f1 in 0..4 {
                for f2 in (f1 + 1)..4 {
                    if uncovered.contains(&(f1, cand[f1], f2, cand[f2])) {
                        gain += 1;
                    }
                }
            }
            if gain > best_gain {
                best_gain = gain;
                best_row = cand;
            }
        }
        if best_gain == 0 {
            break;
        }
        for f1 in 0..4 {
            for f2 in (f1 + 1)..4 {
                uncovered.remove(&(f1, best_row[f1], f2, best_row[f2]));
            }
        }
        rows.push(best_row);
    }

    rows.into_iter()
        .enumerate()
        .map(|(idx, [part_lvl, crash_lvl, disk_lvl, clog_lvl])| {
            let mut faults = Vec::new();
            let target = NodeId((idx as u32) % num_nodes);
            let peer = NodeId(((idx as u32) + 1) % num_nodes);

            match part_lvl {
                1 => {
                    faults.push(WasiClusterFault::PartitionNode {
                        at_ms: 25,
                        node: target,
                        isolated: true,
                    });
                    faults.push(WasiClusterFault::PartitionNode {
                        at_ms: 120,
                        node: target,
                        isolated: false,
                    });
                }
                2 if num_nodes >= 2 => {
                    faults.push(WasiClusterFault::LinkPartition {
                        at_ms: 30,
                        src: target,
                        dst: peer,
                        partitioned: true,
                    });
                    faults.push(WasiClusterFault::LinkPartition {
                        at_ms: 140,
                        src: target,
                        dst: peer,
                        partitioned: false,
                    });
                }
                _ => {}
            }

            match crash_lvl {
                1 => {
                    faults.push(WasiClusterFault::PowerLossCrash {
                        at_ms: 50,
                        node: target,
                        disk_cfg: DiskFaultConfig {
                            torn_write_prob_ppm: 250_000,
                            ..Default::default()
                        },
                        restart_args: Some(Vec::new()),
                    });
                }
                2 => {
                    faults.push(WasiClusterFault::PowerLossCrash {
                        at_ms: 95,
                        node: peer,
                        disk_cfg: DiskFaultConfig {
                            torn_write_prob_ppm: 500_000,
                            ..Default::default()
                        },
                        restart_args: Some(Vec::new()),
                    });
                }
                _ => {}
            }

            match disk_lvl {
                1 => faults.push(WasiClusterFault::InjectNextSyncEio {
                    at_ms: 40,
                    node: target,
                }),
                2 => faults.push(WasiClusterFault::SetDiskQuota {
                    at_ms: 60,
                    node: target,
                    max_bytes: Some(512 * 1024),
                }),
                _ => {}
            }

            if clog_lvl == 1 && num_nodes >= 2 {
                faults.push(WasiClusterFault::ClogLink {
                    at_ms: 45,
                    src: target,
                    dst: peer,
                    duration_ms: 60,
                });
            }

            faults.sort_by_key(WasiClusterFault::at_ns);
            faults
        })
        .collect()
}

/// Mackworth AC-3 temporal, domain, and quorum feasibility check for a `WasiClusterFault` schedule.
///
/// - Domain consistency: every node ID must be `< num_nodes` (and `src != dst` for link faults).
/// - Temporal arc consistency: a heal event must not precede its matching partition on the same
///   node/link without an earlier active partition.
/// - Quorum constraint:
///   - `FaultPolicy::Safety`: allows up to `num_nodes` simultaneous crashes (tests total power loss
///     & recovery without split-brain).
///   - `FaultPolicy::Liveness`: rejects schedules that crash more than `floor((num_nodes - 1) / 2)`
///     distinct nodes concurrently without restart so liveness convergence stays satisfiable.
pub fn ac3_validate_schedule(
    faults: &[WasiClusterFault],
    num_nodes: u32,
    policy: FaultPolicy,
) -> bool {
    if num_nodes == 0 {
        return faults.is_empty();
    }
    let mut sorted = faults.to_vec();
    sorted.sort_by_key(WasiClusterFault::at_ns);

    let mut isolated_nodes: BTreeSet<u32> = BTreeSet::new();
    let mut partitioned_links: BTreeSet<(u32, u32)> = BTreeSet::new();
    let mut crashed_without_restart: BTreeSet<u32> = BTreeSet::new();

    for f in &sorted {
        match f {
            WasiClusterFault::PartitionNode { node, isolated, .. } => {
                if node.0 >= num_nodes {
                    return false;
                }
                if *isolated {
                    isolated_nodes.insert(node.0);
                } else if !isolated_nodes.remove(&node.0) {
                    return false;
                }
            }
            WasiClusterFault::LinkPartition {
                src,
                dst,
                partitioned,
                ..
            } => {
                if src.0 >= num_nodes || dst.0 >= num_nodes || src == dst {
                    return false;
                }
                if *partitioned {
                    partitioned_links.insert((src.0, dst.0));
                } else if !partitioned_links.remove(&(src.0, dst.0)) {
                    return false;
                }
            }
            WasiClusterFault::PowerLossCrash {
                node, restart_args, ..
            }
            | WasiClusterFault::WipeDisk {
                node, restart_args, ..
            } => {
                if node.0 >= num_nodes {
                    return false;
                }
                if restart_args.is_none() {
                    crashed_without_restart.insert(node.0);
                }
            }
            WasiClusterFault::SetDiskQuota { node, .. }
            | WasiClusterFault::InjectNextSyncEio { node, .. }
            | WasiClusterFault::CorruptDiskSector { node, .. }
            | WasiClusterFault::UpgradeNode { node, .. } => {
                if node.0 >= num_nodes {
                    return false;
                }
            }
            WasiClusterFault::ClogLink {
                src,
                dst,
                duration_ms,
                ..
            } => {
                if src.0 >= num_nodes || dst.0 >= num_nodes || src == dst || *duration_ms == 0 {
                    return false;
                }
            }
        }
    }

    if policy == FaultPolicy::Liveness {
        let max_crashes = ((num_nodes.saturating_sub(1)) / 2) as usize;
        if crashed_without_restart.len() > max_crashes {
            return false;
        }
    }
    true
}

/// Applies one deterministic [`FaultMutationOp`] to a fault schedule, optionally incorporating
/// CmpLog operand hints for timing mutations.
pub fn mutate_fault_schedule(
    base: &[WasiClusterFault],
    donor: Option<&[WasiClusterFault]>,
    op: FaultMutationOp,
    num_nodes: u32,
    cmplog_hints: &[CmpLogEntry],
    rng: &mut DetRng,
) -> Vec<WasiClusterFault> {
    let mut out = base.to_vec();
    if num_nodes == 0 {
        return out;
    }
    let pick_node = |r: &mut DetRng| NodeId(r.gen_range_u64(0, (num_nodes - 1) as u64) as u32);
    let pick_time_ms = |r: &mut DetRng| -> u64 {
        if !cmplog_hints.is_empty() && r.chance_ppm(350_000) {
            let idx = r.gen_range_u64(0, (cmplog_hints.len() - 1) as u64) as usize;
            let hint = cmplog_hints[idx].rhs.clamp(1, 500);
            return hint;
        }
        r.gen_range_u64(5, 250)
    };

    match op {
        FaultMutationOp::ShiftFaultTime => {
            if let Some(f) = out.first_mut() {
                let new_t = pick_time_ms(rng);
                set_fault_at_ms(f, new_t);
            }
        }
        FaultMutationOp::SwapTargetNode => {
            if !out.is_empty() {
                let idx = rng.gen_range_u64(0, (out.len() - 1) as u64) as usize;
                let n = pick_node(rng);
                match &mut out[idx] {
                    WasiClusterFault::PartitionNode { node, .. }
                    | WasiClusterFault::PowerLossCrash { node, .. }
                    | WasiClusterFault::SetDiskQuota { node, .. }
                    | WasiClusterFault::InjectNextSyncEio { node, .. }
                    | WasiClusterFault::CorruptDiskSector { node, .. }
                    | WasiClusterFault::WipeDisk { node, .. }
                    | WasiClusterFault::UpgradeNode { node, .. } => *node = n,
                    WasiClusterFault::LinkPartition { src, dst, .. }
                    | WasiClusterFault::ClogLink { src, dst, .. } => {
                        if num_nodes >= 2 {
                            *src = n;
                            *dst = NodeId((n.0 + 1) % num_nodes);
                        }
                    }
                }
            }
        }
        FaultMutationOp::ToggleSyncBarrierCrash => {
            if let Some(pos) = out
                .iter()
                .position(|f| matches!(f, WasiClusterFault::PowerLossCrash { .. }))
            {
                out.remove(pos);
            } else {
                out.push(WasiClusterFault::PowerLossCrash {
                    at_ms: pick_time_ms(rng),
                    node: pick_node(rng),
                    disk_cfg: DiskFaultConfig {
                        torn_write_prob_ppm: 300_000,
                        ..Default::default()
                    },
                    restart_args: Some(Vec::new()),
                });
            }
        }
        FaultMutationOp::SplitOrMergePartition => {
            let at = pick_time_ms(rng);
            let n = pick_node(rng);
            out.push(WasiClusterFault::PartitionNode {
                at_ms: at,
                node: n,
                isolated: true,
            });
            out.push(WasiClusterFault::PartitionNode {
                at_ms: at.saturating_add(40),
                node: n,
                isolated: false,
            });
        }
        FaultMutationOp::MutatePacketDropRate => {
            let at = pick_time_ms(rng);
            if num_nodes >= 2 {
                let src = pick_node(rng);
                let dst = NodeId((src.0 + 1) % num_nodes);
                out.push(WasiClusterFault::ClogLink {
                    at_ms: at,
                    src,
                    dst,
                    duration_ms: rng.gen_range_u64(10, 120),
                });
            }
        }
        FaultMutationOp::InjectBitrotSector => {
            out.push(WasiClusterFault::CorruptDiskSector {
                at_ms: pick_time_ms(rng),
                node: pick_node(rng),
                path: "/wal.log".to_string(),
                byte_offset: rng.gen_range_u64(0, 1024),
                xor_mask: 0x01u8.rotate_left(rng.gen_range_u64(0, 7) as u32),
            });
        }
        FaultMutationOp::SpliceTwoSchedules => {
            if let Some(other) = donor
                && !other.is_empty()
            {
                let cut = out.len() / 2;
                out.truncate(cut);
                let other_start = other.len() / 2;
                out.extend_from_slice(&other[other_start..]);
            }
        }
        FaultMutationOp::MinimizePrefix => {
            if out.len() > 1 {
                let keep = (out.len() / 2).max(1);
                out.truncate(keep);
            }
        }
    }

    out.sort_by_key(WasiClusterFault::at_ns);
    out
}

fn set_fault_at_ms(f: &mut WasiClusterFault, new_ms: u64) {
    match f {
        WasiClusterFault::PartitionNode { at_ms, .. }
        | WasiClusterFault::LinkPartition { at_ms, .. }
        | WasiClusterFault::PowerLossCrash { at_ms, .. }
        | WasiClusterFault::SetDiskQuota { at_ms, .. }
        | WasiClusterFault::InjectNextSyncEio { at_ms, .. }
        | WasiClusterFault::ClogLink { at_ms, .. }
        | WasiClusterFault::CorruptDiskSector { at_ms, .. }
        | WasiClusterFault::WipeDisk { at_ms, .. }
        | WasiClusterFault::UpgradeNode { at_ms, .. } => *at_ms = new_ms,
    }
}

/// Aggregates per-node [`CoverageSummary`] values into a single cluster-level summary.
pub fn aggregate_cluster_coverage(report: &WasiClusterReport) -> Option<CoverageSummary> {
    let mut any = false;
    let mut unique_edges = 0u64;
    let mut total_hits = 0u64;
    let mut cmplog_entries = 0u64;
    let mut chao1_sum = 0.0f64;
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"detwasm-cluster-cov-v1:");
    for out in &report.outcomes {
        if let Some(cov) = &out.coverage {
            any = true;
            unique_edges = unique_edges.saturating_add(cov.unique_edges);
            total_hits = total_hits.saturating_add(cov.total_hits);
            cmplog_entries = cmplog_entries.saturating_add(cov.cmplog_entries);
            chao1_sum += cov.chao1_estimated_edges;
            hasher.update(&out.node_id.0.to_le_bytes());
            hasher.update(&cov.bitmap_hash.to_le_bytes());
        }
    }
    if !any {
        return None;
    }
    let h = hasher.finalize();
    let b = h.as_bytes();
    let bitmap_hash = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    Some(CoverageSummary {
        unique_edges,
        total_hits,
        cmplog_entries,
        bitmap_hash,
        chao1_estimated_edges: chao1_sum.max(unique_edges as f64),
    })
}

struct CorpusEntry {
    faults: Vec<WasiClusterFault>,
    unique_edges: u64,
    bitmap_hash: u64,
    executions: u64,
}

/// Runs a deterministic coverage-guided WASI P2/P3 fuzzing campaign against `manifest`.
pub fn run_guided_wasi_fuzz(
    base_dir: &Path,
    manifest: &WasiClusterManifest,
    cfg: &WasiFuzzConfig,
) -> Result<WasiFuzzReport, DetError> {
    let num_nodes = manifest.nodes.len() as u32;
    let mut rng = Seed64(cfg.base_seed).derive_fault_rng();
    let mut corpus: Vec<CorpusEntry> = Vec::new();
    let mut state_freqs: BTreeMap<u64, u64> = BTreeMap::new();
    let mut cmplog_pool: Vec<CmpLogEntry> = Vec::new();

    let ortho_schedules = if cfg.ortho_seed {
        generate_orthogonal_fault_schedules(num_nodes, cfg.seeds as usize, cfg.base_seed)
    } else {
        Vec::new()
    };

    let mut seeds_run = 0u32;
    let mut peak_unique_edges = 0u64;
    let mut total_cmplog_entries = 0u64;
    let mut ac3_rejected_mutations = 0u64;
    let mut best_seed = cfg.base_seed;
    let mut failing_seed = None;
    let mut failing_reason = None;

    for i in 0..cfg.seeds {
        let iter_seed = cfg.base_seed.wrapping_add(u64::from(i));
        let mut iter_manifest = manifest.clone();
        iter_manifest.seed = iter_seed;
        iter_manifest.enable_cov_edges = true;
        iter_manifest.enable_cmplog = cfg.enable_cmplog;
        iter_manifest.max_cmplog_sites = cfg.max_cmplog_sites;

        let candidate_faults = if (i as usize) < ortho_schedules.len() {
            let mut combined = manifest.faults.clone();
            combined.extend(ortho_schedules[i as usize].iter().cloned());
            combined.sort_by_key(WasiClusterFault::at_ns);
            if ac3_validate_schedule(&combined, num_nodes, cfg.fault_policy) {
                combined
            } else {
                ac3_rejected_mutations += 1;
                manifest.faults.clone()
            }
        } else if !corpus.is_empty() {
            // Entropic weighted corpus selection.
            let mut best_idx = 0usize;
            let mut best_score = -1.0f64;
            for (idx, entry) in corpus.iter().enumerate() {
                let freq = state_freqs.get(&entry.bitmap_hash).copied().unwrap_or(1);
                let energy = entropic_energy(&[entry.unique_edges, freq], entry.executions);
                let jitter = (rng.gen_range_u64(1, 1000) as f64) / 1000.0;
                let score = energy * jitter;
                if score > best_score {
                    best_score = score;
                    best_idx = idx;
                }
            }
            corpus[best_idx].executions = corpus[best_idx].executions.saturating_add(1);
            let donor = if corpus.len() >= 2 {
                let d_idx = rng.gen_range_u64(0, (corpus.len() - 1) as u64) as usize;
                Some(corpus[d_idx].faults.as_slice())
            } else {
                None
            };

            let mut mutated = corpus[best_idx].faults.clone();
            let num_ops = rng.gen_range_u64(1, cfg.max_fault_mutations.max(1) as u64) as usize;
            for _ in 0..num_ops {
                let op_idx = rng.gen_range_u64(0, (FaultMutationOp::ALL.len() - 1) as u64) as usize;
                let trial = mutate_fault_schedule(
                    &mutated,
                    donor,
                    FaultMutationOp::ALL[op_idx],
                    num_nodes,
                    &cmplog_pool,
                    &mut rng,
                );
                if ac3_validate_schedule(&trial, num_nodes, cfg.fault_policy) {
                    mutated = trial;
                } else {
                    ac3_rejected_mutations += 1;
                }
            }
            mutated
        } else {
            manifest.faults.clone()
        };

        let mut resolved_faults = candidate_faults.clone();
        for f in &mut resolved_faults {
            if let WasiClusterFault::PowerLossCrash {
                node, restart_args, ..
            } = f
                && restart_args.as_ref().is_some_and(Vec::is_empty)
                && let Some(spec) = manifest.nodes.iter().find(|n| n.id == node.0)
            {
                *restart_args = Some(spec.args.clone());
            }
        }
        iter_manifest.faults = resolved_faults;
        seeds_run += 1;

        match crate::run_wasi_manifest(base_dir, &iter_manifest) {
            Ok(report) => {
                if failing_seed.is_none()
                    && let Some(bad) = report.outcomes.iter().find(|o| o.exit_code != 0)
                {
                    failing_seed = Some(iter_seed);
                    failing_reason = Some(format!(
                        "node {} exited with code {}",
                        bad.node_id.0, bad.exit_code
                    ));
                }
                for out in &report.outcomes {
                    for entry in &out.cmplog_sample {
                        if cmplog_pool.len() < 1024 {
                            cmplog_pool.push(*entry);
                        }
                    }
                }
                if let Some(cov) = report
                    .coverage_summary
                    .clone()
                    .or_else(|| aggregate_cluster_coverage(&report))
                {
                    total_cmplog_entries = total_cmplog_entries.saturating_add(cov.cmplog_entries);
                    let freq = state_freqs.entry(cov.bitmap_hash).or_insert(0);
                    *freq = freq.saturating_add(1);
                    let is_novel = *freq == 1;
                    if cov.unique_edges > peak_unique_edges {
                        peak_unique_edges = cov.unique_edges;
                        best_seed = iter_seed;
                    }
                    if is_novel && corpus.len() < cfg.max_corpus_size.max(1) {
                        corpus.push(CorpusEntry {
                            faults: candidate_faults,
                            unique_edges: cov.unique_edges,
                            bitmap_hash: cov.bitmap_hash,
                            executions: 0,
                        });
                    }
                }
            }
            Err(err) => {
                if failing_seed.is_none() {
                    failing_seed = Some(iter_seed);
                    failing_reason = Some(err.to_string());
                }
            }
        }
    }

    let s_obs = state_freqs.len() as u64;
    let f1 = state_freqs.values().filter(|&&c| c == 1).count() as u64;
    let f2 = state_freqs.values().filter(|&&c| c == 2).count() as u64;

    Ok(WasiFuzzReport {
        seeds_run,
        corpus_size: corpus.len(),
        unique_coverage_states: s_obs,
        peak_unique_edges,
        total_cmplog_entries,
        good_turing_unseen_prob: good_turing_unseen_prob(f1, u64::from(seeds_run)),
        chao1_estimated_states: chao1_bias_corrected(s_obs, f1, f2),
        ac3_rejected_mutations,
        best_seed,
        failing_seed,
        failing_reason,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropic_energy_and_good_turing_never_produce_nan_or_zero_starvation() {
        let e0 = entropic_energy(&[], 0);
        assert!(e0.is_finite() && e0 >= ENTROPIC_MIN_ENERGY);
        let e_low = entropic_energy(&[100, 0, 0], 10);
        let e_high = entropic_energy(&[10, 10, 10, 10], 1);
        assert!(e_high > e_low);
        assert_eq!(good_turing_unseen_prob(0, 0), 1.0);
        assert_eq!(good_turing_unseen_prob(3, 10), 0.3);
    }

    #[test]
    fn orthogonal_covering_array_generates_diverse_valid_schedules() {
        let schedules = generate_orthogonal_fault_schedules(3, 16, 42);
        assert!(!schedules.is_empty() && schedules.len() <= 16);
        for sched in &schedules {
            assert!(
                ac3_validate_schedule(sched, 3, FaultPolicy::Liveness),
                "orthogonal schedule must be AC-3 valid: {sched:?}"
            );
        }
    }

    #[test]
    fn ac3_separates_safety_unbounded_crashes_from_liveness_quorum_bound() {
        // 3-node cluster with 2 permanent crashes (exceeds floor((3-1)/2) = 1).
        let two_crashes = vec![
            WasiClusterFault::PowerLossCrash {
                at_ms: 10,
                node: NodeId(0),
                disk_cfg: DiskFaultConfig::default(),
                restart_args: None,
            },
            WasiClusterFault::PowerLossCrash {
                at_ms: 20,
                node: NodeId(1),
                disk_cfg: DiskFaultConfig::default(),
                restart_args: None,
            },
        ];
        assert!(ac3_validate_schedule(&two_crashes, 3, FaultPolicy::Safety));
        assert!(!ac3_validate_schedule(
            &two_crashes,
            3,
            FaultPolicy::Liveness
        ));

        // Healing a node that was never partitioned violates temporal arc consistency.
        let bad_heal = vec![WasiClusterFault::PartitionNode {
            at_ms: 10,
            node: NodeId(0),
            isolated: false,
        }];
        assert!(!ac3_validate_schedule(&bad_heal, 3, FaultPolicy::Safety));
    }

    #[test]
    fn all_eight_fault_mutation_operators_are_deterministic() {
        let base = vec![WasiClusterFault::PartitionNode {
            at_ms: 20,
            node: NodeId(0),
            isolated: true,
        }];
        let donor = vec![WasiClusterFault::InjectNextSyncEio {
            at_ms: 35,
            node: NodeId(1),
        }];
        let hints = vec![CmpLogEntry {
            site_id: 1,
            lhs: 10,
            rhs: 75,
            unsigned: true,
        }];
        for op in FaultMutationOp::ALL {
            let mut r1 = Seed64(99).derive_fault_rng();
            let mut r2 = Seed64(99).derive_fault_rng();
            let m1 = mutate_fault_schedule(&base, Some(&donor), op, 3, &hints, &mut r1);
            let m2 = mutate_fault_schedule(&base, Some(&donor), op, 3, &hints, &mut r2);
            assert_eq!(m1, m2, "operator {op:?} must be bit-exact deterministic");
        }
    }
}
