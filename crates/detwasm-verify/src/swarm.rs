#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Multi-core deterministic swarm search and guided trace-prefix exploration.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use detwasm_sim::{
    ChaosConfig, GuidanceSummary, InvariantViolation, ScheduledFault, SimCluster, SimNode,
    SometimesSummary, SwarmProfile,
};
use detwasm_types::{DetError, PageHash, Seed64};

use crate::BranchStep;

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
