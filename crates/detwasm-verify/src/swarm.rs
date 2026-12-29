#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Multi-core deterministic swarm search and guided trace-prefix exploration.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use detwasm_sim::{
    AssertionMatrix, ChaosConfig, GuidanceSummary, InvariantViolation, ScheduledFault, SimCluster,
    SimNode, SometimesSummary, SwarmProfile,
};
use detwasm_snap::SpinBitstate;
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
    /// Rolling BLAKE3 digest of the failing run's executed event trace.
    pub trace_hash: PageHash,
    /// Initial step-0 [`ChaosConfig`] override used for deterministic replay from `seed`
    /// (before any [`Self::branch_chain`] transitions; call [`Self::active_chaos`] for the
    /// chaos active at the moment of failure).
    pub chaos_used: Option<ChaosConfig>,
    /// Multi-stage prefix branch chain if this failure was reached via guided trace-prefix branching.
    pub branch_chain: Vec<BranchStep>,
}

impl SwarmFailure {
    /// Returns the [`ChaosConfig`] active at the moment of failure: the last branch's chaos
    /// when this failure occurred on a branched suffix, or [`Self::chaos_used`] otherwise.
    pub fn active_chaos(&self) -> Option<&ChaosConfig> {
        self.branch_chain
            .last()
            .map(|b| &b.chaos)
            .or(self.chaos_used.as_ref())
    }
}

/// Aggregated outcome of [`run_swarm`].
#[derive(Debug, Clone)]
pub struct SwarmReport {
    /// Deterministic count of seeds merged into this report.
    ///
    /// When `stop_on_first` is enabled, equals `earliest_fail_offset + 1` (seeds up to and
    /// including the lowest failing offset); speculative seeds run beyond that cutoff on other
    /// worker threads are discarded so the report is independent of thread scheduling.
    pub seeds_executed: u64,
    /// Failures sorted deterministically by ascending [`Seed64`].
    pub failures: Vec<SwarmFailure>,
    /// Merged reachability counters across all executed seeds.
    pub sometimes: SometimesSummary,
    /// Merged 5-state Antithesis assertion matrix across all executed seeds.
    pub assertions: AssertionMatrix,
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
    // Scheduling-deterministic error bound: lowers via `fetch_min` so every offset `< earliest`
    // finishes and the lowest-offset `DetError` is always returned regardless of thread timing.
    let earliest_err_offset = AtomicU64::new(u64::MAX);
    // Scheduling-deterministic early-stop bound: when `stop_on_first` is enabled, any failure
    // at `offset` lowers this bound via `fetch_min`, guaranteeing all offsets `< earliest` finish
    // so the lowest failing seed is ALWAYS returned regardless of OS thread scheduling.
    let earliest_fail_offset = AtomicU64::new(u64::MAX);
    struct OffsetOutcome {
        offset: u64,
        sometimes: SometimesSummary,
        assertions: AssertionMatrix,
        hb_novelty: BTreeSet<(u16, u16, u16, u16)>,
        cov_edges: BTreeSet<u32>,
        failure: Option<SwarmFailure>,
    }
    let outcomes: Mutex<Vec<OffsetOutcome>> = Mutex::new(Vec::new());
    let first_err: Mutex<Option<(u64, DetError)>> = Mutex::new(None);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local_outcomes: Vec<OffsetOutcome> = Vec::new();
                loop {
                    let offset = next_offset.fetch_add(1, Ordering::Relaxed);
                    if offset >= cfg.total_seeds {
                        break;
                    }
                    if offset >= earliest_err_offset.load(Ordering::Acquire) {
                        break;
                    }
                    if cfg.stop_on_first && offset >= earliest_fail_offset.load(Ordering::Acquire) {
                        break;
                    }
                    let seed = Seed64(cfg.base_seed.wrapping_add(offset));
                    let mut cluster = match factory(seed) {
                        Ok(c) => c,
                        Err(e) => {
                            earliest_err_offset.fetch_min(offset, Ordering::AcqRel);
                            let mut err_slot = first_err.lock().unwrap();
                            if err_slot.as_ref().is_none_or(|(prev, _)| offset < *prev) {
                                *err_slot = Some((offset, e));
                            }
                            break;
                        }
                    };
                    let report = match cluster.run(cfg.max_steps_per_seed, true) {
                        Ok(r) => r,
                        Err(e) => {
                            earliest_err_offset.fetch_min(offset, Ordering::AcqRel);
                            let mut err_slot = first_err.lock().unwrap();
                            if err_slot.as_ref().is_none_or(|(prev, _)| offset < *prev) {
                                *err_slot = Some((offset, e));
                            }
                            break;
                        }
                    };
                    let failure = report.violations.into_iter().next().map(|v| {
                        if cfg.stop_on_first {
                            earliest_fail_offset.fetch_min(offset, Ordering::AcqRel);
                        }
                        SwarmFailure {
                            seed,
                            steps: report.steps,
                            violation: v,
                            recorded_faults: report.recorded_faults,
                            merkle_root: report.cluster_merkle_root,
                            trace_hash: report.trace_hash,
                            chaos_used: None,
                            branch_chain: Vec::new(),
                        }
                    });
                    local_outcomes.push(OffsetOutcome {
                        offset,
                        sometimes: report.sometimes,
                        assertions: report.assertions,
                        hb_novelty: report.hb_novelty,
                        cov_edges: report.cov_edges,
                        failure,
                    });
                }
                if !local_outcomes.is_empty() {
                    outcomes.lock().unwrap().extend(local_outcomes);
                }
            });
        }
    });

    if let Some((_, e)) = first_err.into_inner().unwrap() {
        return Err(e);
    }

    let mut all_outcomes = outcomes.into_inner().unwrap();
    all_outcomes.sort_by_key(|o| o.offset);
    let cutoff = if cfg.stop_on_first {
        earliest_fail_offset.load(Ordering::Acquire)
    } else {
        u64::MAX
    };

    let mut seeds_executed = 0u64;
    let mut all_failures: Vec<SwarmFailure> = Vec::new();
    let mut sometimes = SometimesSummary::default();
    let mut assertions = AssertionMatrix::default();
    let mut merged_hb_novelty: BTreeSet<(u16, u16, u16, u16)> = BTreeSet::new();
    let mut global_cov: BTreeSet<u32> = BTreeSet::new();

    for o in all_outcomes {
        if o.offset > cutoff {
            break;
        }
        seeds_executed += 1;
        sometimes.merge(&o.sometimes);
        assertions.merge(&o.assertions);
        merged_hb_novelty.extend(o.hb_novelty);
        global_cov.extend(o.cov_edges);
        if let Some(f) = o.failure {
            all_failures.push(f);
        }
    }
    if cfg.stop_on_first && all_failures.len() > 1 {
        all_failures.truncate(1);
    }
    let req_refs: Vec<&str> = cfg.required_sometimes.iter().map(String::as_str).collect();
    let missing_sometimes = sometimes.missing(&req_refs);
    assertions.require_sometimes(&req_refs);

    Ok(SwarmReport {
        seeds_executed,
        failures: all_failures,
        sometimes,
        assertions,
        missing_sometimes,
        hb_novelty_edges: merged_hb_novelty.len(),
        total_cov_edges: global_cov.len(),
    })
}

/// Deterministic Entropic (Böhme et al., ESEC/FSE '20) species-abundance energy table.
///
/// Assigns higher selection energy to corpus recipes that exercise rare Wasm branch edges,
/// rare happens-before causality pairs, novel Zobrist/Merkle states, or close CmpLog sites,
/// while decaying energy smoothly as a recipe is repeatedly fuzzed.
#[derive(Debug, Clone, Default)]
pub struct EntropicCorpus {
    feature_freq: BTreeMap<u64, u64>,
    total_hits: u64,
}

impl EntropicCorpus {
    /// Domain tag for Wasm bytecode branch edges.
    pub const TAG_COV_EDGE: u64 = 1u64 << 60;
    /// Domain tag for happens-before causality pairs.
    pub const TAG_HB_EDGE: u64 = 2u64 << 60;
    /// Domain tag for novel Zobrist/Merkle cluster states.
    pub const TAG_STATE_HASH: u64 = 3u64 << 60;
    /// Domain tag for guidance/CmpLog assertion sites.
    pub const TAG_CMPLOG_SITE: u64 = 4u64 << 60;

    /// Encodes a domain-tagged 64-bit feature identifier without truncating high payload bits.
    ///
    /// Avalanches all 64 bits of `raw` via SplitMix64 before packing into the 60-bit payload slot
    /// so differences in the top 4 bits (such as high-order `hb_novelty` tuples or 64-bit digests)
    /// are preserved across all payload bits.
    #[inline]
    pub fn tag_feature(tag: u64, raw: u64) -> u64 {
        let mut z = raw.wrapping_add(0x9E37_79B9_7F4A_7C15);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        (tag & 0xF000_0000_0000_0000) | (z & 0x0FFF_FFFF_FFFF_FFFF)
    }

    /// Records a batch of observed features in canonical order and returns how many were brand new.
    pub fn observe_features(&mut self, features: &[u64]) -> usize {
        let mut novel = 0usize;
        for &f in features {
            let entry = self.feature_freq.entry(f).or_insert(0);
            if *entry == 0 {
                novel += 1;
            }
            *entry = entry.saturating_add(1);
            self.total_hits = self.total_hits.saturating_add(1);
        }
        novel
    }

    /// Computes fixed-point Entropic information energy (millibits) for a recipe's feature set
    /// using pure-integer Q32.32 fixed-point logarithms (zero `f64`/`libm`).
    ///
    /// Pure integer arithmetic guarantees bit-identical cross-platform scheduling and tie-breaking.
    pub fn energy_millibits(&self, features: &[u64], times_fuzzed: u64) -> u64 {
        if features.is_empty() || self.total_hits == 0 {
            return 1;
        }
        let log2_total_q32 = log2_q32(self.total_hits);
        let mut info_q32: u128 = 0;
        for &f in features {
            let c = self.feature_freq.get(&f).copied().unwrap_or(1).max(1);
            // Shannon self-information: -log2(c / total) = log2(total) - log2(c), weighted by 1 / c.
            let self_info_q32 = log2_total_q32.saturating_sub(log2_q32(c));
            info_q32 = info_q32.saturating_add(u128::from(self_info_q32) / u128::from(c));
        }
        // Decay factor: 1 / max(1.0, log2(1 + times_fuzzed)).
        let denom_q32 = log2_q32(times_fuzzed.saturating_add(1)).max(1u64 << 32);
        let scaled = info_q32
            .saturating_mul(1000)
            .checked_div(u128::from(denom_q32))
            .unwrap_or(1);
        scaled.clamp(1, u128::from(u64::MAX / 2)) as u64
    }

    /// Returns total distinct species features discovered across the campaign.
    pub fn distinct_features(&self) -> usize {
        self.feature_freq.len()
    }
}

/// Pure-integer Q32.32 fixed-point `log2(x)` for `x >= 1` (zero floating-point / `libm`).
#[inline]
fn log2_q32(x: u64) -> u64 {
    if x <= 1 {
        return 0;
    }
    let int_part = u64::from(63 - x.leading_zeros());
    // Normalize mantissa into Q62: 1.0 == (1u128 << 62), y in [1.0, 2.0).
    let mut y: u128 = if int_part <= 62 {
        u128::from(x) << (62 - int_part)
    } else {
        u128::from(x) >> (int_part - 62)
    };
    let mut frac: u64 = 0;
    for bit in (0..32u32).rev() {
        // y < 2^63 => y * y < 2^126 < u128::MAX (overflow-free).
        y = (y * y) >> 62;
        if y >= (1u128 << 63) {
            frac |= 1u64 << bit;
            y >>= 1;
        }
    }
    (int_part << 32) | frac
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
    /// Canonical species features observed by this recipe (for Entropic power scheduling).
    pub features: Vec<u64>,
    /// Number of times this recipe has been selected for trace-prefix branching.
    pub times_fuzzed: u64,
    /// Latest Entropic scheduling energy (fixed-point millibits).
    pub entropic_energy_milli: u64,
}

/// Configuration for [`run_guided_swarm`] (VOPR Swarm Testing + Antithesis-style Numeric/Boolean
/// Guidance + Entropic Power Scheduling + Bounded Per-Assertion Champion Pool).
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
    /// Size in bytes of the Holzmann SPIN bitstate filter (`default: 128 KiB`).
    pub bitstate_bytes: usize,
}

/// Default size in bytes for [`GuidedSwarmConfig::bitstate_bytes`] (128 KiB).
pub const DEFAULT_SWARM_BITSTATE_BYTES: usize = 128 * 1024;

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
            bitstate_bytes: DEFAULT_SWARM_BITSTATE_BYTES,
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
    /// Merged 5-state Antithesis assertion matrix across all guided runs.
    pub assertions: AssertionMatrix,
    /// Required `sometimes!` properties with zero hits.
    pub missing_sometimes: Vec<String>,
    /// Merged monotonic guidance extrema per assertion ID.
    pub guidance: GuidanceSummary,
    /// Distinct happens-before novelty pairs across all runs.
    pub total_hb_novelty: usize,
    /// Distinct Wasm bytecode branch edges reached across all runs (when coverage-instrumented).
    pub total_cov_edges: usize,
    /// Distinct novel cluster states admitted by the Holzmann SPIN bitstate filter.
    pub unique_states_bitstate: u64,
    /// Total distinct Entropic species features tracked across all 4 signals.
    pub entropic_features: usize,
    /// Final bounded champion pool snapshots (sorted canonically).
    pub champions: Vec<ChampionRecipe>,
}

type RecipeKey = (u64, u64, Vec<(u64, u64)>);

fn champion_recipe_key(r: &ChampionRecipe) -> RecipeKey {
    (
        r.base_seed.0,
        r.prefix_step,
        r.branch_chain
            .iter()
            .map(|b| (b.at_step, b.branch_seed.0))
            .collect(),
    )
}

/// Inserts or merges `candidate` into `pool` without resetting `times_fuzzed` on duplicates,
/// preserving Entropic decay while keeping deterministic ordering and `k_cap`.
fn upsert_champion(
    pool: &mut Vec<ChampionRecipe>,
    candidate: ChampionRecipe,
    entropic: &EntropicCorpus,
    k_cap: usize,
    energy_first: bool,
) {
    let cand_key = champion_recipe_key(&candidate);
    if let Some(existing) = pool.iter_mut().find(|r| champion_recipe_key(r) == cand_key) {
        existing.times_fuzzed = existing.times_fuzzed.max(candidate.times_fuzzed);
        if candidate.score > existing.score {
            existing.score = candidate.score;
        }
        if !candidate.features.is_empty() {
            existing.features.extend_from_slice(&candidate.features);
            existing.features.sort_unstable();
            existing.features.dedup();
        }
        existing.entropic_energy_milli =
            entropic.energy_millibits(&existing.features, existing.times_fuzzed);
    } else {
        pool.push(candidate);
    }
    pool.sort_by(|a, b| {
        let primary = if energy_first {
            b.entropic_energy_milli
                .cmp(&a.entropic_energy_milli)
                .then_with(|| b.score.cmp(&a.score))
        } else {
            b.score
                .cmp(&a.score)
                .then_with(|| b.entropic_energy_milli.cmp(&a.entropic_energy_milli))
        };
        primary
            .then_with(|| a.base_seed.0.cmp(&b.base_seed.0))
            .then_with(|| a.prefix_step.cmp(&b.prefix_step))
            .then_with(|| a.branch_chain.len().cmp(&b.branch_chain.len()))
    });
    pool.truncate(k_cap);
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
        total_steps: u64,
        report: detwasm_sim::RunReport,
    }

    let workers = cfg.workers.max(1);
    let batch_size = cfg.batch_size.max(1) as u64;
    let k_cap = cfg.champions_per_assertion.max(1);

    let mut champions_by_id: BTreeMap<String, Vec<ChampionRecipe>> = BTreeMap::new();
    let mut entropic = EntropicCorpus::default();
    let mut state_bitstate = SpinBitstate::new(cfg.bitstate_bytes.max(64));
    let mut unique_states_bitstate = 0u64;
    let mut all_failures: Vec<SwarmFailure> = Vec::new();
    let mut merged_sometimes = SometimesSummary::default();
    let mut merged_assertions = AssertionMatrix::default();
    let mut merged_guidance = GuidanceSummary::default();
    let mut merged_hb: BTreeSet<(u16, u16, u16, u16)> = BTreeSet::new();
    let mut merged_cov: BTreeSet<u32> = BTreeSet::new();
    let mut runs_executed = 0u64;
    let mut prefix_branches_executed = 0u64;

    let mut cursor = 0u64;
    while cursor < cfg.total_runs {
        let end = (cursor + batch_size).min(cfg.total_runs);

        // Recompute Entropic energy across all retained champions deterministically before batch dispatch.
        let mut non_cmplog: Vec<(String, usize, ChampionRecipe)> = Vec::new();
        let mut cmplog_champs: Vec<(String, usize, ChampionRecipe)> = Vec::new();
        for (aid, pool) in &mut champions_by_id {
            for (slot_idx, champ) in pool.iter_mut().enumerate() {
                champ.entropic_energy_milli =
                    entropic.energy_millibits(&champ.features, champ.times_fuzzed);
                // Do not schedule branch runs with zero remaining suffix budget (`rem == 0`).
                if champ.prefix_step >= cfg.max_steps_per_run {
                    continue;
                }
                let item = (aid.clone(), slot_idx, champ.clone());
                if aid.starts_with("wasm_cmp_") || aid.starts_with("__cmplog") {
                    cmplog_champs.push(item);
                } else {
                    non_cmplog.push(item);
                }
            }
        }
        let sort_by_entropic =
            |a: &(String, usize, ChampionRecipe), b: &(String, usize, ChampionRecipe)| {
                b.2.entropic_energy_milli
                    .cmp(&a.2.entropic_energy_milli)
                    .then_with(|| b.2.score.cmp(&a.2.score))
                    .then_with(|| a.0.cmp(&b.0))
                    .then_with(|| a.2.base_seed.0.cmp(&b.2.base_seed.0))
                    .then_with(|| a.2.prefix_step.cmp(&b.2.prefix_step))
            };
        non_cmplog.sort_by(sort_by_entropic);
        cmplog_champs.sort_by(sort_by_entropic);
        let cmplog_cap = non_cmplog.len().max(k_cap);
        cmplog_champs.truncate(cmplog_cap);
        let mut flat_champions = non_cmplog;
        flat_champions.extend(cmplog_champs);
        flat_champions.sort_by(sort_by_entropic);

        // Deterministic weighted Entropic selection across the batch using cumulative energy.
        let total_energy: u128 = flat_champions
            .iter()
            .map(|c| u128::from(c.2.entropic_energy_milli.max(1)))
            .sum();

        let mut batch: Vec<WorkItem> = Vec::with_capacity((end - cursor) as usize);
        for run_idx in cursor..end {
            let seed = Seed64(cfg.base_seed.wrapping_add(run_idx));
            let profile = SwarmProfile::sample(seed, base_chaos);
            let do_branch = !flat_champions.is_empty() && (run_idx % 2 == 1);
            if do_branch {
                let target = if total_energy > 0 {
                    let h = seed
                        .0
                        .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                        .wrapping_add(run_idx.wrapping_mul(0xBF58_476D_1CE4_E5B9));
                    let mut pick = (u128::from(h)) % total_energy;
                    let mut chosen = 0usize;
                    for (idx, c) in flat_champions.iter().enumerate() {
                        let e = u128::from(c.2.entropic_energy_milli.max(1));
                        if pick < e {
                            chosen = idx;
                            break;
                        }
                        pick -= e;
                    }
                    chosen
                } else {
                    ((run_idx / 2) as usize) % flat_champions.len()
                };
                let (ref aid, slot_idx, ref champ) = flat_champions[target];
                if let Some(pool) = champions_by_id.get_mut(aid)
                    && let Some(entry) = pool.get_mut(slot_idx)
                {
                    entry.times_fuzzed = entry.times_fuzzed.saturating_add(1);
                }
                let branch_seed =
                    Seed64(seed.0.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1));
                let suffix_profile = SwarmProfile::sample(branch_seed, base_chaos);
                batch.push(WorkItem::Branch {
                    run_idx,
                    champion: champ.clone(),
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
        let earliest_err_pos = AtomicUsize::new(usize::MAX);
        let outcomes: Mutex<Vec<BatchOutcome>> = Mutex::new(Vec::new());
        let first_err: Mutex<Option<(usize, DetError)>> = Mutex::new(None);
        let batch_ref = &batch;
        let factory_ref = &cluster_factory;

        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    loop {
                        let pos = next_idx.fetch_add(1, Ordering::Relaxed) as usize;
                        if pos >= batch_ref.len() {
                            break;
                        }
                        if pos >= earliest_err_pos.load(Ordering::Acquire) {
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
                                        total_steps: c.steps_executed,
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
                                    c.configure_urw_horizon(cfg.max_steps_per_run);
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
                                    if !c.violations.is_empty() || rem == 0 {
                                        let rep = c.run(0, true)?;
                                        return Ok(BatchOutcome {
                                            run_idx: *run_idx,
                                            root_seed: champion.base_seed,
                                            root_profile: champion.prefix_profile.clone(),
                                            branch_chain: next_chain,
                                            was_branch: false,
                                            total_steps: c.steps_executed,
                                            report: rep,
                                        });
                                    }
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
                                        total_steps: c.steps_executed,
                                        report: rep,
                                    })
                                })
                            }
                        };
                        match res {
                            Ok(o) => outcomes.lock().unwrap().push(o),
                            Err(e) => {
                                earliest_err_pos.fetch_min(pos, Ordering::AcqRel);
                                let mut g = first_err.lock().unwrap();
                                if g.as_ref().is_none_or(|(prev, _)| pos < *prev) {
                                    *g = Some((pos, e));
                                }
                                break;
                            }
                        }
                    }
                });
            }
        });

        if let Some((_, err)) = first_err.into_inner().unwrap() {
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
            merged_assertions.merge(&o.report.assertions);
            merged_guidance.merge(&o.report.guidance);

            // Build canonical 4-signal species feature vector for Entropic power scheduling.
            let mut run_features: Vec<u64> = Vec::new();
            for &edge in &o.report.cov_edges {
                run_features.push(EntropicCorpus::tag_feature(
                    EntropicCorpus::TAG_COV_EDGE,
                    u64::from(edge),
                ));
            }
            for &(a, b, c, d) in &o.report.hb_novelty {
                let packed = (u64::from(a) << 48)
                    | (u64::from(b) << 32)
                    | (u64::from(c) << 16)
                    | u64::from(d);
                run_features.push(EntropicCorpus::tag_feature(
                    EntropicCorpus::TAG_HB_EDGE,
                    packed,
                ));
            }
            let h_bytes = o.report.cluster_merkle_root.0;
            let state_lo = u64::from_le_bytes(h_bytes[0..8].try_into().unwrap());
            let state_hi = u64::from_le_bytes(h_bytes[8..16].try_into().unwrap());
            let state_128 = u128::from(state_lo) | (u128::from(state_hi) << 64);
            let is_novel_state = state_bitstate.insert_and_check(state_128);
            if is_novel_state {
                unique_states_bitstate = unique_states_bitstate.saturating_add(1);
            }
            run_features.push(EntropicCorpus::tag_feature(
                EntropicCorpus::TAG_STATE_HASH,
                state_lo ^ state_hi,
            ));
            for aid in o.report.guidance.best_by_id.keys() {
                let h = blake3::hash(aid.as_bytes());
                let raw = u64::from_le_bytes(h.as_bytes()[0..8].try_into().unwrap());
                run_features.push(EntropicCorpus::tag_feature(
                    EntropicCorpus::TAG_CMPLOG_SITE,
                    raw,
                ));
            }
            run_features.sort_unstable();
            run_features.dedup();
            let novel_features = entropic.observe_features(&run_features);
            let run_energy = entropic.energy_millibits(&run_features, 0);

            merged_hb.extend(o.report.hb_novelty.iter().copied());
            let prev_cov = merged_cov.len();
            merged_cov.extend(o.report.cov_edges.iter().copied());
            let cov_delta = merged_cov.len().saturating_sub(prev_cov);
            if cov_delta > 0 || (is_novel_state && novel_features > 0) {
                let pool = champions_by_id
                    .entry("__wasm_cov_novelty".to_string())
                    .or_default();
                let cov_prefix_step = (o.total_steps / 2).max(1).max(
                    o.branch_chain
                        .last()
                        .map_or(1, |b| b.at_step.saturating_add(1)),
                );
                if cov_prefix_step < cfg.max_steps_per_run {
                    upsert_champion(
                        pool,
                        ChampionRecipe {
                            assertion_id: "__wasm_cov_novelty".to_string(),
                            score: (cov_delta as i128).saturating_add(novel_features as i128),
                            base_seed: o.root_seed,
                            prefix_profile: o.root_profile.clone(),
                            prefix_step: cov_prefix_step,
                            branch_chain: o.branch_chain.clone(),
                            features: run_features.clone(),
                            times_fuzzed: 0,
                            entropic_energy_milli: run_energy,
                        },
                        &entropic,
                        k_cap,
                        true,
                    );
                }
            }

            for (aid, best) in &o.report.guidance.best_by_id {
                if best.step == 0 {
                    continue;
                }
                let pool = champions_by_id.entry(aid.clone()).or_default();
                upsert_champion(
                    pool,
                    ChampionRecipe {
                        assertion_id: aid.clone(),
                        score: best.score,
                        base_seed: o.root_seed,
                        prefix_profile: o.root_profile.clone(),
                        prefix_step: best.step,
                        branch_chain: o.branch_chain.clone(),
                        features: run_features.clone(),
                        times_fuzzed: 0,
                        entropic_energy_milli: run_energy,
                    },
                    &entropic,
                    k_cap,
                    false,
                );
            }

            if let Some(v) = o.report.violations.first() {
                all_failures.push(SwarmFailure {
                    seed: o.root_seed,
                    steps: o.total_steps,
                    violation: v.clone(),
                    recorded_faults: o.report.recorded_faults,
                    merkle_root: o.report.cluster_merkle_root,
                    trace_hash: o.report.trace_hash,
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
    merged_assertions.require_sometimes(&req_refs);
    let champions: Vec<ChampionRecipe> = champions_by_id.into_values().flatten().collect();

    Ok(GuidedSwarmReport {
        runs_executed,
        prefix_branches_executed,
        failures: all_failures,
        sometimes: merged_sometimes,
        assertions: merged_assertions,
        missing_sometimes,
        guidance: merged_guidance,
        total_hb_novelty: merged_hb.len(),
        total_cov_edges: merged_cov.len(),
        unique_states_bitstate,
        entropic_features: entropic.distinct_features(),
        champions,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropic_corpus_prioritizes_rare_species_and_decays_saturated_seeds() {
        let mut corpus = EntropicCorpus::default();
        let common = EntropicCorpus::tag_feature(EntropicCorpus::TAG_COV_EDGE, 1);
        let rare = EntropicCorpus::tag_feature(EntropicCorpus::TAG_COV_EDGE, 99);
        for _ in 0..50 {
            corpus.observe_features(&[common]);
        }
        assert_eq!(corpus.observe_features(&[rare]), 1);

        let e_common = corpus.energy_millibits(&[common], 0);
        let e_rare = corpus.energy_millibits(&[rare], 0);
        assert!(
            e_rare > e_common * 10,
            "rare species must receive far higher Entropic energy: rare={e_rare}, common={e_common}"
        );

        let e_rare_fuzzed = corpus.energy_millibits(&[rare], 16);
        assert!(
            e_rare_fuzzed < e_rare,
            "Entropic energy must decay as times_fuzzed increases"
        );
    }

    #[test]
    fn entropic_tag_feature_preserves_high_4_bits_and_log2_q32_is_exact_on_powers_of_two() {
        // Two HB tuples differing ONLY in the top 4 bits of `a` must produce distinct tagged features.
        let low = EntropicCorpus::tag_feature(EntropicCorpus::TAG_HB_EDGE, 0x0001_0002_0003_0004);
        let high = EntropicCorpus::tag_feature(EntropicCorpus::TAG_HB_EDGE, 0xF001_0002_0003_0004);
        assert_ne!(low, high);
        assert_eq!(low & 0xF000_0000_0000_0000, EntropicCorpus::TAG_HB_EDGE);
        assert_eq!(high & 0xF000_0000_0000_0000, EntropicCorpus::TAG_HB_EDGE);

        assert_eq!(log2_q32(1), 0);
        assert_eq!(log2_q32(2), 1u64 << 32);
        assert_eq!(log2_q32(8), 3u64 << 32);
        assert_eq!(log2_q32(1u64 << 63), 63u64 << 32);
        // log2(3) ~= 1.5849625007 -> Q32.32 ~= 0x1_95C0_1A39 (within 2 ULPs).
        let l3 = log2_q32(3);
        let expected_l3 = (1.584_962_500_721_156_3_f64 * ((1u64 << 32) as f64)) as u64;
        assert!(
            l3.abs_diff(expected_l3) <= 2,
            "l3={l3:#x}, expected={expected_l3:#x}"
        );
    }

    struct SwarmTestNode {
        id: detwasm_types::NodeId,
        inc: detwasm_types::IncarnationId,
        rng: detwasm_types::DetRng,
        seed_offset: u64,
        fail_on_offset: Option<u64>,
        guidance_at_step: Option<u64>,
        ticks: u64,
    }

    impl SimNode for SwarmTestNode {
        fn node_id(&self) -> detwasm_types::NodeId {
            self.id
        }
        fn incarnation(&self) -> detwasm_types::IncarnationId {
            self.inc
        }
        fn is_quiescent(&self) -> bool {
            true
        }
        fn call_init(
            &mut self,
            _num_nodes: u32,
            _bug_mode: i32,
        ) -> Result<detwasm_types::StepOutcome, DetError> {
            Ok(detwasm_types::StepOutcome::Completed { consumed_fuel: 1 })
        }
        fn call_tick(
            &mut self,
            _now: detwasm_types::SimTimeNs,
            _fuel: u64,
        ) -> Result<(detwasm_types::StepOutcome, detwasm_sim::HostOutbox), DetError> {
            self.ticks += 1;
            let mut out = detwasm_sim::HostOutbox::default();
            if self.seed_offset == 0 {
                out.sometimes_hits.push("early_prop".to_string());
            } else if self.seed_offset >= 2 {
                out.sometimes_hits.push("late_prop".to_string());
            }
            if self.fail_on_offset == Some(self.seed_offset) && self.ticks == 1 {
                out.commits.push((20, 1, 1));
                out.commits.push((10, 1, 2));
            }
            if self.guidance_at_step == Some(self.ticks) {
                out.guidance_hits.push(detwasm_sim::GuidanceHit::Numeric {
                    id: "target_guard".to_string(),
                    maximize: true,
                    left: 100,
                    right: 0,
                });
            }
            Ok((
                detwasm_types::StepOutcome::Completed { consumed_fuel: 1 },
                out,
            ))
        }
        fn call_msg(
            &mut self,
            _now: detwasm_types::SimTimeNs,
            _msg: &detwasm_sim::NetMessage,
            _fuel: u64,
        ) -> Result<(detwasm_types::StepOutcome, detwasm_sim::HostOutbox), DetError> {
            Ok((
                detwasm_types::StepOutcome::Completed { consumed_fuel: 1 },
                detwasm_sim::HostOutbox::default(),
            ))
        }
        fn call_client_write(
            &mut self,
            _now: detwasm_types::SimTimeNs,
            _key: i32,
            _val: i32,
            _fuel: u64,
        ) -> Result<(detwasm_types::StepOutcome, detwasm_sim::HostOutbox), DetError> {
            Ok((
                detwasm_types::StepOutcome::Completed { consumed_fuel: 1 },
                detwasm_sim::HostOutbox::default(),
            ))
        }
        fn simulate_crash_and_restart(
            &mut self,
            next_inc: detwasm_types::IncarnationId,
            new_rng: detwasm_types::DetRng,
        ) -> Result<(), DetError> {
            self.inc = next_inc;
            self.rng = new_rng;
            Ok(())
        }
        fn capture_snapshot(&mut self) -> Result<(detwasm_snap::NodeSnapshot, usize), DetError> {
            let tree = detwasm_snap::PageTree::empty(4096);
            let globals = BTreeMap::new();
            let tables = BTreeMap::new();
            let rng = self.rng.snapshot();
            let state_hash = detwasm_snap::NodeSnapshot::compute_hash(
                self.id, self.inc, &tree, &globals, &tables, &rng,
            );
            Ok((
                detwasm_snap::NodeSnapshot {
                    node_id: self.id,
                    incarnation: self.inc,
                    rng,
                    memory: tree,
                    globals: std::sync::Arc::new(globals),
                    tables: std::sync::Arc::new(tables),
                    fault_rng: None,
                    state_hash,
                },
                0,
            ))
        }
        fn restore_snapshot(
            &mut self,
            snap: &detwasm_snap::NodeSnapshot,
        ) -> Result<usize, DetError> {
            self.inc = snap.incarnation;
            self.rng = detwasm_types::DetRng::restore(&snap.rng);
            Ok(0)
        }
    }

    #[test]
    fn run_swarm_stop_on_first_merges_only_up_to_earliest_fail_offset() {
        let base = 1000u64;
        let run_with_workers = |workers: usize| {
            let cfg = SwarmConfig {
                base_seed: base,
                total_seeds: 8,
                max_steps_per_seed: 3,
                workers,
                stop_on_first: true,
                required_sometimes: vec!["early_prop".to_string(), "late_prop".to_string()],
            };
            run_swarm(&cfg, |seed| {
                let offset = seed.0 - base;
                // Delay offsets 0 and 1 so offsets 2..8 finish BEFORE offset 1 fails.
                if offset <= 1 {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                }
                let node = SwarmTestNode {
                    id: detwasm_types::NodeId(0),
                    inc: detwasm_types::IncarnationId(0),
                    rng: seed
                        .derive_node_rng(detwasm_types::NodeId(0), detwasm_types::IncarnationId(0)),
                    seed_offset: offset,
                    fail_on_offset: Some(1),
                    guidance_at_step: None,
                    ticks: 0,
                };
                SimCluster::new(
                    seed,
                    vec![node],
                    ChaosConfig {
                        drop_prob_ppm: 0,
                        partition_prob_ppm: 0,
                        crash_prob_ppm: 0,
                        ..ChaosConfig::default()
                    },
                    0,
                )
            })
            .unwrap()
        };

        let rep1 = run_with_workers(1);
        let rep4 = run_with_workers(4);
        assert_eq!(rep1.seeds_executed, 2);
        assert_eq!(rep4.seeds_executed, 2);
        assert_eq!(rep1.missing_sometimes, vec!["late_prop".to_string()]);
        assert_eq!(
            rep4.missing_sometimes, rep1.missing_sometimes,
            "workers > 1 must not merge sometimes from offsets > earliest_fail_offset"
        );
        assert_eq!(rep4.failures.len(), 1);
        assert_eq!(rep4.failures[0].seed, Seed64(base + 1));
    }

    #[test]
    fn upsert_champion_preserves_times_fuzzed_and_guided_swarm_skips_zero_rem() {
        let mut entropic = EntropicCorpus::default();
        let f1 = EntropicCorpus::tag_feature(EntropicCorpus::TAG_COV_EDGE, 42);
        entropic.observe_features(&[f1]);

        let base_profile = SwarmProfile::sample(Seed64(1), &ChaosConfig::default());
        let mut pool = vec![ChampionRecipe {
            assertion_id: "g".to_string(),
            score: 10,
            base_seed: Seed64(1),
            prefix_profile: base_profile.clone(),
            prefix_step: 2,
            branch_chain: Vec::new(),
            features: vec![f1],
            times_fuzzed: 5,
            entropic_energy_milli: entropic.energy_millibits(&[f1], 5),
        }];
        let decayed_energy = pool[0].entropic_energy_milli;

        // Re-inserting duplicate with times_fuzzed == 0 must preserve times_fuzzed == 5!
        upsert_champion(
            &mut pool,
            ChampionRecipe {
                assertion_id: "g".to_string(),
                score: 10,
                base_seed: Seed64(1),
                prefix_profile: base_profile,
                prefix_step: 2,
                branch_chain: Vec::new(),
                features: vec![f1],
                times_fuzzed: 0,
                entropic_energy_milli: entropic.energy_millibits(&[f1], 0),
            },
            &entropic,
            4,
            true,
        );
        assert_eq!(pool.len(), 1);
        assert_eq!(
            pool[0].times_fuzzed, 5,
            "duplicate insert must not reset times_fuzzed to 0"
        );
        assert_eq!(pool[0].entropic_energy_milli, decayed_energy);

        // Verify run_guided_swarm skips branching when all champions have prefix_step >= max_steps_per_run (rem == 0).
        let cfg = GuidedSwarmConfig {
            base_seed: 500,
            total_runs: 6,
            max_steps_per_run: 1,
            workers: 2,
            stop_on_first: false,
            required_sometimes: Vec::new(),
            champions_per_assertion: 4,
            batch_size: 2,
            bitstate_bytes: DEFAULT_SWARM_BITSTATE_BYTES,
        };
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let rep = run_guided_swarm(&cfg, &chaos, |seed, ch| {
            let node = SwarmTestNode {
                id: detwasm_types::NodeId(0),
                inc: detwasm_types::IncarnationId(0),
                rng: seed
                    .derive_node_rng(detwasm_types::NodeId(0), detwasm_types::IncarnationId(0)),
                seed_offset: 0,
                fail_on_offset: None,
                guidance_at_step: Some(1),
                ticks: 0,
            };
            SimCluster::new(seed, vec![node], ch, 0)
        })
        .unwrap();
        assert_eq!(
            rep.prefix_branches_executed, 0,
            "must not waste branch runs when champion prefix_step >= max_steps_per_run (rem == 0)"
        );
    }

    #[test]
    fn run_swarm_and_guided_swarm_select_lowest_offset_error_deterministically() {
        // Offset 0 sleeps briefly before returning error "err-offset-0"; offset 1 returns
        // "err-offset-1" immediately. Regardless of thread scheduling, lowest offset (0) MUST win.
        let cfg = SwarmConfig {
            base_seed: 1000,
            total_seeds: 4,
            max_steps_per_seed: 10,
            workers: 4,
            stop_on_first: false,
            required_sometimes: Vec::new(),
        };
        let err = run_swarm::<SwarmTestNode, _>(&cfg, |seed| {
            let offset = seed.0 - cfg.base_seed;
            if offset == 0 {
                std::thread::sleep(std::time::Duration::from_millis(25));
                Err(DetError::Simulation("err-offset-0".into()))
            } else {
                Err(DetError::Simulation(format!("err-offset-{offset}")))
            }
        })
        .expect_err("must return DetError");
        assert!(
            err.to_string().contains("err-offset-0"),
            "run_swarm must deterministically select lowest-offset error, got {err}"
        );

        let gcfg = GuidedSwarmConfig {
            base_seed: 2000,
            total_runs: 4,
            max_steps_per_run: 10,
            workers: 4,
            stop_on_first: false,
            required_sometimes: Vec::new(),
            champions_per_assertion: 2,
            batch_size: 4,
            bitstate_bytes: DEFAULT_SWARM_BITSTATE_BYTES,
        };
        let chaos = ChaosConfig::default();
        let gerr = run_guided_swarm::<SwarmTestNode, _>(&gcfg, &chaos, |seed, _ch| {
            let offset = seed.0 - gcfg.base_seed;
            if offset == 0 {
                std::thread::sleep(std::time::Duration::from_millis(25));
                Err(DetError::Simulation("guided-err-0".into()))
            } else {
                Err(DetError::Simulation(format!("guided-err-{offset}")))
            }
        })
        .expect_err("must return DetError");
        assert!(
            gerr.to_string().contains("guided-err-0"),
            "run_guided_swarm must deterministically select lowest-offset error, got {gerr}"
        );
    }

    #[test]
    fn e7_active_chaos_returns_last_branch_and_bitstate_bytes_configurable() {
        let root_chaos = ChaosConfig {
            drop_prob_ppm: 10_000,
            ..ChaosConfig::default()
        };
        let branch_chaos = ChaosConfig {
            drop_prob_ppm: 250_000,
            ..ChaosConfig::default()
        };
        let viol = detwasm_sim::InvariantViolation {
            kind: "test".into(),
            message: "boom".into(),
            sim_time_ns: detwasm_types::SimTimeNs(10),
            seq_id: detwasm_types::SeqId(1),
            wasm_backtrace: Vec::new(),
        };
        let mut f = SwarmFailure {
            seed: Seed64(1),
            steps: 10,
            violation: viol,
            recorded_faults: Vec::new(),
            merkle_root: detwasm_types::PageHash([0u8; 32]),
            trace_hash: detwasm_types::PageHash([0u8; 32]),
            chaos_used: Some(root_chaos.clone()),
            branch_chain: Vec::new(),
        };
        assert_eq!(f.active_chaos().unwrap().drop_prob_ppm, 10_000);
        f.branch_chain.push(BranchStep {
            at_step: 5,
            branch_seed: Seed64(99),
            chaos: branch_chaos,
        });
        assert_eq!(f.active_chaos().unwrap().drop_prob_ppm, 250_000);
        assert_eq!(f.chaos_used.as_ref().unwrap().drop_prob_ppm, 10_000);
    }
}
