#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Single-threaded discrete-event deterministic cluster simulator.
//!
//! [`SimCluster`] drives any collection of guest actors implementing [`SimNode`] through a
//! strictly ordered min-heap of [`ScheduledEvent`]s keyed by `(deliver_at, seq_id)`.
//!
//! Key determinism invariants:
//! - Network delivery, client workload, and fault injection use separate domain-separated
//!   [`DetRng`] streams so removing faults during `ddmin` shrinking never perturbs unrelated
//!   network delays or node PRNG draws.
//! - Every node crash increments [`IncarnationId`], fencing stale in-flight timers and writes.
//! - All maps and snapshot stores use `BTreeMap` (zero `HashMap`/`HashSet`), guaranteeing
//!   identical iteration order and BLAKE3 Merkle roots across platforms.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use detwasm_snap::{NodeSnapshot, SnapshotStore};
use detwasm_types::{
    CrashReason, DetError, DetRng, DetRngState, IncarnationId, NodeId, PageHash, Seed64, SeqId,
    SimTimeNs, SnapshotId, StepOutcome, TraceEntry, trace_kind,
};
use serde::{Deserialize, Serialize};

/// Inter-node message routed through [`SimCluster`]'s simulated network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetMessage {
    /// Sender node ID.
    pub src: NodeId,
    /// Destination node ID.
    pub dst: NodeId,
    /// Protocol-defined message discriminant.
    pub msg_type: i32,
    /// Protocol term, epoch, or view number.
    pub term: i32,
    /// Protocol key or log index.
    pub key: i32,
    /// Protocol value payload.
    pub val: i32,
}

/// Protocol commit logged by an actor during simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRecord {
    /// Logical simulation timestamp when the commit was logged.
    pub sim_time_ns: SimTimeNs,
    /// Global event sequence ID of the step that emitted the commit.
    pub seq_id: SeqId,
    /// Node that logged the commit.
    pub node: NodeId,
    /// Term or epoch associated with the commit.
    pub term: i32,
    /// Committed key.
    pub key: i32,
    /// Committed value.
    pub val: i32,
}

/// Safety or invariant violation detected during simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    /// Short machine-readable violation classifier (e.g., `"STALE_LEADER_SPLIT_BRAIN"`).
    pub kind: String,
    /// Logical timestamp at which the violation was observed.
    pub sim_time_ns: SimTimeNs,
    /// Global event sequence ID that triggered the violation.
    pub seq_id: SeqId,
    /// Human-readable diagnostic details including offending nodes, terms, and keys.
    pub message: String,
}

/// Fault operation recorded on a fault tape or replayed during shrinking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultOp {
    /// Isolate or heal a node across all peer links in [`PartitionMatrix`].
    PartitionNode {
        /// `true` to blackhole all peer traffic; `false` to heal.
        isolated: bool,
    },
    /// Crash a node and schedule its restart after `restart_delay_ms`.
    CrashNode {
        /// Virtual milliseconds before the crashed node reboots with a new incarnation.
        restart_delay_ms: u64,
    },
}

/// Recorded or replayed deterministic fault event consumed by `detwasm-verify`'s shrinker.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledFault {
    /// Step index at which this fault was originally scheduled.
    pub trigger_step: u64,
    /// Logical timestamp when the fault takes effect.
    pub deliver_at: SimTimeNs,
    /// Target node affected by the fault.
    pub target: NodeId,
    /// Fault operation to inject.
    pub op: FaultOp,
}

/// Controls whether chaos faults are sampled stochastically (`Record`) or replayed from a tape (`Replay`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultTapeMode {
    /// Sample faults from `fault_rng` and append them to `recorded_faults`.
    #[default]
    Record,
    /// Suppress stochastic fault sampling and inject only the provided tape at recorded step indices.
    Replay(Vec<ScheduledFault>),
    /// Position-independent time-anchored replay: injects each fault when `sim_now >= deliver_at`
    /// so dropping earlier faults during shrinking never shifts downstream fault timestamps.
    ReplayAnchored(Vec<ScheduledFault>),
}

/// VOPR-style per-seed swarm fault regime (Groce et al., ISSTA '12).
///
/// Samples a sparse subset of active fault axes and non-uniform multipliers from a seed
/// so different seeds explore qualitatively different failure environments instead of a
/// single medium-chaos average.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwarmProfile {
    /// Human-readable regime tag (e.g., `"partition_heavy"`, `"crash_storm"`, `"pctcp_deep"`).
    pub regime: String,
    /// Whether network packet drops are enabled in this regime.
    pub enable_drops: bool,
    /// Whether node partitions are enabled in this regime.
    pub enable_partitions: bool,
    /// Whether node crash/restarts are enabled in this regime.
    pub enable_crashes: bool,
    /// Multiplicative drop-rate scale in percent (`0..=300`).
    pub drop_scale_pct: u32,
    /// Multiplicative partition-rate scale in percent (`0..=300`).
    pub partition_scale_pct: u32,
    /// Multiplicative crash-rate scale in percent (`0..=300`).
    pub crash_scale_pct: u32,
    /// Optional PCTCP priority-change depth override (`0` keeps base scheduler).
    pub pctcp_depth: usize,
    /// When `true`, enables ASPLOS '25 Selectively Uniform Random Walk (`SchedulerMode::Urw`).
    #[serde(default)]
    pub use_urw: bool,
}

impl SwarmProfile {
    /// Deterministically samples a sparse VOPR-style swarm regime from `seed`.
    pub fn sample(seed: Seed64, _base: &ChaosConfig) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-swarm-profile-v1:");
        h.update(&seed.0.to_le_bytes());
        let mut rng = DetRng::from_seed(*h.finalize().as_bytes(), 0);
        let mode = rng.gen_range_u64(0, 5);
        match mode {
            0 => Self {
                regime: "partition_heavy".to_string(),
                enable_drops: rng.chance_ppm(500_000),
                enable_partitions: true,
                enable_crashes: rng.chance_ppm(250_000),
                drop_scale_pct: rng.gen_range_u64(50, 150) as u32,
                partition_scale_pct: rng.gen_range_u64(150, 300) as u32,
                crash_scale_pct: rng.gen_range_u64(0, 80) as u32,
                pctcp_depth: 0,
                use_urw: false,
            },
            1 => Self {
                regime: "crash_storm".to_string(),
                enable_drops: rng.chance_ppm(400_000),
                enable_partitions: rng.chance_ppm(500_000),
                enable_crashes: true,
                drop_scale_pct: rng.gen_range_u64(25, 120) as u32,
                partition_scale_pct: rng.gen_range_u64(50, 150) as u32,
                crash_scale_pct: rng.gen_range_u64(150, 300) as u32,
                pctcp_depth: 0,
                use_urw: false,
            },
            2 => Self {
                regime: "drop_reorder_heavy".to_string(),
                enable_drops: true,
                enable_partitions: rng.chance_ppm(600_000),
                enable_crashes: rng.chance_ppm(300_000),
                drop_scale_pct: rng.gen_range_u64(150, 300) as u32,
                partition_scale_pct: rng.gen_range_u64(50, 150) as u32,
                crash_scale_pct: rng.gen_range_u64(25, 100) as u32,
                pctcp_depth: 0,
                use_urw: false,
            },
            3 => Self {
                regime: "pctcp_deep".to_string(),
                enable_drops: rng.chance_ppm(700_000),
                enable_partitions: true,
                enable_crashes: rng.chance_ppm(700_000),
                drop_scale_pct: rng.gen_range_u64(80, 180) as u32,
                partition_scale_pct: rng.gen_range_u64(80, 200) as u32,
                crash_scale_pct: rng.gen_range_u64(80, 200) as u32,
                pctcp_depth: rng.gen_range_u64(2, 5) as usize,
                use_urw: false,
            },
            4 => Self {
                regime: "urw_uniform".to_string(),
                enable_drops: rng.chance_ppm(700_000),
                enable_partitions: true,
                enable_crashes: rng.chance_ppm(700_000),
                drop_scale_pct: rng.gen_range_u64(70, 170) as u32,
                partition_scale_pct: rng.gen_range_u64(70, 180) as u32,
                crash_scale_pct: rng.gen_range_u64(70, 180) as u32,
                pctcp_depth: 0,
                use_urw: true,
            },
            _ => Self {
                regime: "balanced_sparse".to_string(),
                enable_drops: true,
                enable_partitions: true,
                enable_crashes: true,
                drop_scale_pct: rng.gen_range_u64(50, 150) as u32,
                partition_scale_pct: rng.gen_range_u64(50, 150) as u32,
                crash_scale_pct: rng.gen_range_u64(50, 150) as u32,
                pctcp_depth: 0,
                use_urw: false,
            },
        }
    }

    /// Applies this swarm regime onto a base [`ChaosConfig`].
    pub fn apply(&self, base: &ChaosConfig) -> ChaosConfig {
        let mut c = base.clone();
        c.drop_prob_ppm = if self.enable_drops {
            base.drop_prob_ppm
                .saturating_mul(self.drop_scale_pct)
                .saturating_div(100)
                .min(900_000)
        } else {
            0
        };
        c.partition_prob_ppm = if self.enable_partitions {
            base.partition_prob_ppm
                .saturating_mul(self.partition_scale_pct)
                .saturating_div(100)
                .min(500_000)
        } else {
            0
        };
        c.crash_prob_ppm = if self.enable_crashes {
            base.crash_prob_ppm
                .saturating_mul(self.crash_scale_pct)
                .saturating_div(100)
                .min(500_000)
        } else {
            0
        };
        if self.pctcp_depth >= 1 {
            c.scheduler = SchedulerMode::Pctcp {
                depth: self.pctcp_depth,
                window_ms: 40,
            };
        } else if self.use_urw {
            c.scheduler = SchedulerMode::Urw { window_ms: 40 };
        }
        c
    }
}

/// A single Antithesis-style numeric or boolean guidance observation emitted by a guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GuidanceHit {
    /// Numeric comparison guidance (`left` vs `right`); `maximize == true` rewards larger `left - right`.
    Numeric {
        /// Assertion identifier.
        id: String,
        /// Direction: `true` maximizes `left - right`; `false` minimizes `left - right`.
        maximize: bool,
        /// Left operand.
        left: i64,
        /// Right operand.
        right: i64,
    },
    /// Boolean conjunction guidance (`true_count` out of `total_count`).
    Bool {
        /// Assertion identifier.
        id: String,
        /// Number of sub-conditions satisfied (higher is closer to triggering).
        true_count: u32,
        /// Total sub-conditions in the conjunction.
        total_count: u32,
    },
}

impl GuidanceHit {
    /// Returns the assertion identifier.
    pub fn id(&self) -> &str {
        match self {
            Self::Numeric { id, .. } | Self::Bool { id, .. } => id,
        }
    }

    /// Computes a canonical scalar score where **higher = closer to triggering/violating**.
    pub fn score(&self) -> i128 {
        match *self {
            Self::Numeric {
                maximize,
                left,
                right,
                ..
            } => {
                let diff = i128::from(left) - i128::from(right);
                if maximize { diff } else { -diff }
            }
            Self::Bool {
                true_count,
                total_count,
                ..
            } => {
                if total_count == 0 {
                    0
                } else {
                    (i128::from(true_count) * 1_000_000) / i128::from(total_count)
                }
            }
        }
    }
}

/// Best guidance score observed for a single assertion ID during a simulation run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceBest {
    /// Highest canonical guidance score observed (higher = closer to violation/target).
    pub score: i128,
    /// Discrete simulation step at which this extremum was first reached.
    pub step: u64,
    /// Virtual timestamp at which this extremum was reached.
    pub sim_time_ns: SimTimeNs,
}

/// Per-assertion monotonic guidance extrema captured across a simulation run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuidanceSummary {
    /// Map from assertion ID to its highest observed [`GuidanceBest`].
    pub best_by_id: BTreeMap<String, GuidanceBest>,
}

impl GuidanceSummary {
    /// Records a [`GuidanceHit`] if it strictly improves the monotonic best score for its ID.
    pub fn record(&mut self, hit: &GuidanceHit, step: u64, sim_time_ns: SimTimeNs) -> bool {
        let score = hit.score();
        let entry = self.best_by_id.get(hit.id());
        if entry.is_none_or(|b| score > b.score) {
            self.best_by_id.insert(
                hit.id().to_string(),
                GuidanceBest {
                    score,
                    step,
                    sim_time_ns,
                },
            );
            true
        } else {
            false
        }
    }

    /// Merges another [`GuidanceSummary`] into `self`, keeping the highest score per assertion.
    pub fn merge(&mut self, other: &GuidanceSummary) {
        for (id, b) in &other.best_by_id {
            let b_key = (b.score, Reverse(b.step), Reverse(b.sim_time_ns));
            if self.best_by_id.get(id).is_none_or(|cur| {
                let cur_key = (cur.score, Reverse(cur.step), Reverse(cur.sim_time_ns));
                b_key > cur_key
            }) {
                self.best_by_id.insert(id.clone(), b.clone());
            }
        }
    }
}

/// Antithesis-style reachability counters that catch vacuous test runs.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SometimesSummary {
    /// Map from property name to total hit count.
    pub counts: BTreeMap<String, u64>,
}

impl SometimesSummary {
    /// Increments the hit counter for reachability property `name`.
    pub fn hit(&mut self, name: &str) {
        *self.counts.entry(name.to_string()).or_insert(0) += 1;
    }

    /// Merges counters from another run or worker thread into `self`.
    pub fn merge(&mut self, other: &SometimesSummary) {
        for (k, &v) in &other.counts {
            *self.counts.entry(k.clone()).or_insert(0) += v;
        }
    }

    /// Returns all required property names whose hit count is still zero.
    pub fn missing(&self, required: &[&str]) -> Vec<String> {
        required
            .iter()
            .filter(|&&k| self.counts.get(k).copied().unwrap_or(0) == 0)
            .map(|&s| s.to_string())
            .collect()
    }
}

/// Discrete event payload scheduled in [`SimCluster::queue`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    /// Periodic actor timer tick.
    Tick,
    /// Delivery of an inter-node message.
    DeliverMsg(NetMessage),
    /// External client write command.
    ClientWrite {
        /// Key to write.
        key: i32,
        /// Value to write.
        val: i32,
    },
    /// Crash the target node and schedule a reboot after `restart_delay_ms`.
    CrashNode {
        /// Reboot delay in virtual milliseconds.
        restart_delay_ms: u64,
    },
    /// Reboot a previously crashed node with an incremented [`IncarnationId`].
    RestartNode,
    /// Isolate or heal the target node in the partition matrix.
    PartitionNode {
        /// `true` to isolate; `false` to heal.
        isolated: bool,
    },
}

/// Discrete event ordered strictly by `(deliver_at, seq_id)` in the min-heap.
///
/// `target_incarnation` fences out stale packets and timers scheduled before a node crash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledEvent {
    /// Logical delivery timestamp.
    pub deliver_at: SimTimeNs,
    /// Strictly monotonic tie-breaker sequence ID.
    pub seq_id: SeqId,
    /// Destination node.
    pub target: NodeId,
    /// Optional expected incarnation; mismatched events are dropped as `STALE_DROPPED`.
    pub target_incarnation: Option<IncarnationId>,
    /// Event payload.
    pub kind: EventKind,
}

impl Ord for ScheduledEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        (self.deliver_at, self.seq_id).cmp(&(other.deliver_at, other.seq_id))
    }
}

impl PartialOrd for ScheduledEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Current operational state of a simulated cluster node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeLifecycle {
    /// Node is executing events normally.
    Running,
    /// Node is powered off; ticks, messages, and client writes are silently dropped until reboot.
    Crashed,
}

/// Event scheduling strategy used by [`SimCluster`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SchedulerMode {
    /// Standard earliest-timestamp FIFO ordering (tie-broken by monotonic `seq_id`).
    #[default]
    Fifo,
    /// Protocol-level chain-based Probabilistic Concurrency Testing (PCTCP, Ozkan et al. OOPSLA '18).
    ///
    /// Assigns deterministic random priorities to per-node chains and lowers the active chain's
    /// priority at `depth - 1` random step points, reordering ready events within `window_ms`.
    Pctcp {
        /// Target bug depth (`d >= 1`; `d - 1` priority-change points are scheduled).
        depth: usize,
        /// Concurrent event reordering window in virtual milliseconds.
        window_ms: u64,
    },
    /// Selectively Uniform Random Walk (URW / SURW, Zhao et al., ASPLOS '25).
    ///
    /// Samples concurrent events within `window_ms` weighted by each node's remaining event
    /// budget (`e_i / sum_j e_j`), eliminating the binomial concentration bias of naive random
    /// scheduling so extreme asymmetric interleavings are sampled uniformly.
    Urw {
        /// Concurrent event reordering window in virtual milliseconds.
        window_ms: u64,
    },
}

/// Deterministic ASPLOS '25 Uniform Random Walk (URW) scheduler state (snapshotted for CoW rewind).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct UrwState {
    remaining_per_node: Vec<u64>,
    rng_state: DetRngState,
}

impl Default for UrwState {
    fn default() -> Self {
        Self::new(Seed64(1), 1, 200)
    }
}

impl UrwState {
    fn new(seed: Seed64, num_nodes: usize, horizon_per_node: u64) -> Self {
        let rng = seed.derive_node_rng(NodeId(u32::MAX - 2), IncarnationId(0));
        Self {
            remaining_per_node: vec![horizon_per_node.max(16); num_nodes.max(1)],
            rng_state: rng.snapshot(),
        }
    }

    fn pick_index(&mut self, candidates: &[ScheduledEvent], lifecycle: &[NodeLifecycle]) -> usize {
        if candidates.len() <= 1 {
            return 0;
        }
        let mut per_node: BTreeMap<u32, usize> = BTreeMap::new();
        for (i, c) in candidates.iter().enumerate() {
            let is_running = lifecycle
                .get(c.target.0 as usize)
                .copied()
                .unwrap_or(NodeLifecycle::Running)
                == NodeLifecycle::Running;
            if is_running {
                per_node.entry(c.target.0).or_insert(i);
            }
        }
        if per_node.is_empty() {
            return 0;
        }
        let mut total_weight: u64 = 0;
        for &node_idx in per_node.keys() {
            let w = self
                .remaining_per_node
                .get(node_idx as usize)
                .copied()
                .unwrap_or(1)
                .max(1);
            total_weight = total_weight.saturating_add(w);
        }
        if total_weight == 0 {
            return *per_node.values().next().unwrap_or(&0);
        }
        let mut rng = DetRng::restore(&self.rng_state);
        let mut r = rng.next_u64() % total_weight;
        self.rng_state = rng.snapshot();
        for (&node_idx, &cand_idx) in &per_node {
            let w = self
                .remaining_per_node
                .get(node_idx as usize)
                .copied()
                .unwrap_or(1)
                .max(1);
            if r < w {
                return cand_idx;
            }
            r -= w;
        }
        *per_node.values().last().unwrap_or(&0)
    }

    fn on_step(&mut self, node: NodeId) {
        if let Some(rem) = self.remaining_per_node.get_mut(node.0 as usize) {
            *rem = rem.saturating_sub(1).max(1);
        }
    }
}

/// Deterministic PCTCP priority-chain scheduler state (snapshotted for CoW rewind).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PctcpState {
    depth: usize,
    chain_priorities: Vec<u32>,
    change_points: Vec<u64>,
    next_drop_idx: usize,
}

impl PctcpState {
    fn new(seed: Seed64, num_nodes: usize, depth: usize, horizon_steps: u64) -> Self {
        Self::new_at_step(seed, num_nodes, depth, 0, horizon_steps)
    }

    fn new_at_step(
        seed: Seed64,
        num_nodes: usize,
        depth: usize,
        base_step: u64,
        horizon_steps: u64,
    ) -> Self {
        let mut rng = seed.derive_node_rng(NodeId(u32::MAX - 1), IncarnationId(0));
        let n = num_nodes.max(1);
        let d = depth.max(1);
        let mut prios: Vec<u32> = (0..n).map(|i| (d + i) as u32).collect();
        for i in (1..prios.len()).rev() {
            let j = (rng.next_u64() % ((i + 1) as u64)) as usize;
            prios.swap(i, j);
        }
        let mut change_points = Vec::with_capacity(d.saturating_sub(1));
        let bound = horizon_steps.max(16);
        for _ in 0..d.saturating_sub(1) {
            change_points.push(base_step.saturating_add(rng.gen_range_u64(1, bound)));
        }
        change_points.sort_unstable();
        for i in 1..change_points.len() {
            if change_points[i] <= change_points[i - 1] {
                change_points[i] = change_points[i - 1].saturating_add(1);
            }
        }
        Self {
            depth: d,
            chain_priorities: prios,
            change_points,
            next_drop_idx: 0,
        }
    }

    fn priority_of(&self, node: NodeId) -> u32 {
        self.chain_priorities
            .get(node.0 as usize)
            .copied()
            .unwrap_or(0)
    }

    fn on_step(&mut self, step: u64, active_node: NodeId) {
        if self.next_drop_idx < self.change_points.len()
            && step >= self.change_points[self.next_drop_idx]
        {
            let new_prio = self.next_drop_idx as u32;
            if let Some(slot) = self.chain_priorities.get_mut(active_node.0 as usize) {
                *slot = new_prio;
            }
            self.next_drop_idx += 1;
        }
    }
}

/// Stochastic network, workload, and fault-injection parameters for [`SimCluster`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosConfig {
    /// Probability (in parts per million) that an outbound message is dropped.
    pub drop_prob_ppm: u32,
    /// Minimum one-way simulated network latency in milliseconds.
    pub min_delay_ms: u64,
    /// Maximum one-way simulated network latency in milliseconds.
    pub max_delay_ms: u64,
    /// Per-tick probability (ppm) of toggling a node's network isolation.
    pub partition_prob_ppm: u32,
    /// Per-tick probability (ppm) of crashing a running node.
    pub crash_prob_ppm: u32,
    /// Interval between scheduled actor ticks in virtual milliseconds.
    pub tick_interval_ms: u64,
    /// Per-tick probability (ppm) of injecting a synthetic client write.
    pub client_write_prob_ppm: u32,
    /// Deterministic Wasm instruction fuel quantum granted per actor callback.
    pub fuel_per_step: u64,
    /// Discrete-event scheduling strategy (`Fifo` by default, or `Pctcp`).
    #[serde(default)]
    pub scheduler: SchedulerMode,
}

impl Default for ChaosConfig {
    fn default() -> Self {
        Self {
            drop_prob_ppm: 250_000,
            min_delay_ms: 5,
            max_delay_ms: 60,
            partition_prob_ppm: 120_000,
            crash_prob_ppm: 50_000,
            tick_interval_ms: 20,
            client_write_prob_ppm: 300_000,
            fuel_per_step: 500_000,
            scheduler: SchedulerMode::Fifo,
        }
    }
}

/// Dense `N x N` directed partition matrix (`true` = link open, `false` = blackholed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionMatrix {
    /// Number of nodes in the cluster.
    pub node_count: u32,
    /// Row-major `node_count * node_count` connectivity table indexed by `src * N + dst`.
    pub open: Vec<bool>,
    /// Per-node isolation flags so healing one node never un-isolates another isolated node.
    #[serde(default)]
    pub isolated: Vec<bool>,
}

impl PartitionMatrix {
    /// Creates a fully connected matrix where all directed links are open.
    pub fn all_open(node_count: u32) -> Self {
        Self {
            node_count,
            open: vec![true; (node_count as usize).saturating_mul(node_count as usize)],
            isolated: vec![false; node_count as usize],
        }
    }

    /// Returns `true` if traffic from `src` to `dst` is permitted.
    pub fn is_open(&self, src: NodeId, dst: NodeId) -> bool {
        if src.0 >= self.node_count || dst.0 >= self.node_count {
            return false;
        }
        let idx = (src.0 as usize) * (self.node_count as usize) + (dst.0 as usize);
        self.open.get(idx).copied().unwrap_or(false)
    }

    /// Symmetrically isolates or heals `node` from all peers (leaving self-loop unchanged
    /// and preserving isolation of any other currently isolated peer).
    pub fn set_isolated(&mut self, node: NodeId, isolated: bool) {
        if node.0 >= self.node_count {
            return;
        }
        if self.isolated.len() != self.node_count as usize {
            self.isolated.resize(self.node_count as usize, false);
        }
        self.isolated[node.0 as usize] = isolated;
        let n = self.node_count as usize;
        let u = node.0 as usize;
        for peer in 0..n {
            if peer == u {
                continue;
            }
            let link_open = !self.isolated[u] && !self.isolated[peer];
            self.open[u * n + peer] = link_open;
            self.open[peer * n + u] = link_open;
        }
    }
}

/// Buffered outbound messages and commits emitted by a single [`SimNode`] callback.
#[derive(Debug, Default, Clone)]
pub struct HostOutbox {
    /// Outbound wire messages to route through the simulated network.
    pub sent_msgs: Vec<NetMessage>,
    /// Protocol commits logged as `(term, key, val)`.
    pub commits: Vec<(i32, i32, i32)>,
    /// Guest `always!(id, false)` property failures reported during the step.
    pub always_violations: Vec<String>,
    /// Guest `sometimes!(id, true)` reachability hits reported during the step.
    pub sometimes_hits: Vec<String>,
    /// Guest `unreachable!(id)` hits reported during the step.
    pub unreachable_hits: Vec<String>,
    /// Guest numeric/boolean guidance observations emitted during the step.
    pub guidance_hits: Vec<GuidanceHit>,
    /// Load-time instrumented Wasm bytecode AFL++ edge-pair hashes hit during the step.
    pub cov_edges: Vec<u32>,
    /// Minimum CmpLog operand distance `|lhs - rhs|` observed per Wasm comparison site.
    pub cmp_distances: BTreeMap<u32, u64>,
}

/// Deterministic guest actor interface decoupled from any specific Wasm runtime.
pub trait SimNode {
    /// Returns this node's dense cluster ID.
    fn node_id(&self) -> NodeId;
    /// Returns the node's current restart incarnation.
    fn incarnation(&self) -> IncarnationId;
    /// Returns `true` when no guest frame is mid-execution and snapshotting is sound.
    fn is_quiescent(&self) -> bool;

    /// Invokes the guest's one-time initialization hook.
    fn call_init(&mut self, num_nodes: u32, bug_mode: i32) -> Result<StepOutcome, DetError>;
    /// Advances the guest on a scheduled timer tick.
    fn call_tick(
        &mut self,
        now: SimTimeNs,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError>;
    /// Delivers a network message to the guest.
    fn call_msg(
        &mut self,
        now: SimTimeNs,
        msg: &NetMessage,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError>;
    /// Delivers an external client write to the guest.
    fn call_client_write(
        &mut self,
        now: SimTimeNs,
        key: i32,
        val: i32,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError>;

    /// Resets volatile guest state after a crash and installs a fresh incarnation + PRNG.
    fn simulate_crash_and_restart(
        &mut self,
        next_inc: IncarnationId,
        new_rng: DetRng,
    ) -> Result<(), DetError>;

    /// Captures a quiescent CoW snapshot of the node and returns `(snapshot, dirty_4k_pages)`.
    fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError>;
    /// Restores the node to `snap` and returns the number of 4 KiB pages patched.
    fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError>;

    /// Returns the guest's AFL++ edge-pair coverage `prev_loc` register (default `0`).
    fn cov_prev_loc(&self) -> u32 {
        0
    }

    /// Restores the guest's AFL++ edge-pair coverage `prev_loc` register after CoW rewind.
    fn set_cov_prev_loc(&mut self, _val: u32) {}
}

fn default_seed64() -> Seed64 {
    Seed64(0)
}

/// Serializable snapshot of [`SimCluster`]'s host-side scheduling state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimStateSnapshot {
    /// Logical clock at capture time.
    pub now: SimTimeNs,
    /// Total steps executed prior to capture.
    pub steps_executed: u64,
    /// Next global event sequence ID.
    pub next_seq: u64,
    /// Exact network PRNG cursor.
    pub net_rng: DetRngState,
    /// Exact fault PRNG cursor.
    pub fault_rng: DetRngState,
    /// Network partition matrix.
    pub matrix: PartitionMatrix,
    /// Per-node lifecycle state.
    pub lifecycle: Vec<NodeLifecycle>,
    /// Sorted pending event queue.
    pub events: Vec<ScheduledEvent>,
    /// Commits logged so far.
    pub commits: Vec<CommitRecord>,
    /// Highest committed `(term, node, val)` per key for split-brain detection.
    pub highest_committed_term_by_key: BTreeMap<i32, (i32, NodeId, i32)>,
    /// Next synthetic client write value.
    pub next_client_val: i32,
    /// Cumulative fuel consumed across all nodes.
    pub total_fuel: u64,
    /// Faults recorded so far.
    pub recorded_faults: Vec<ScheduledFault>,
    /// Current cursor into the replay fault tape.
    pub replay_cursor: usize,
    /// Reachability counters accumulated so far.
    pub sometimes: SometimesSummary,
    /// Monotonic guidance extrema accumulated so far.
    #[serde(default)]
    pub guidance: GuidanceSummary,
    /// Distinct Wasm bytecode branch-edge IDs reached so far.
    #[serde(default)]
    pub cov_edges: BTreeSet<u32>,
    violations: Vec<InvariantViolation>,
    trace_entries_len: usize,
    last_merkle_root: [u8; 32],
    pctcp: PctcpState,
    #[serde(default)]
    urw: UrwState,
    hb_novelty: BTreeSet<(u16, u16, u16, u16)>,
    last_node_event: BTreeMap<u16, (u16, u16)>,
    last_global_event: Option<(u16, u16)>,
    #[serde(default)]
    cov_prev_locs: Vec<u32>,
    #[serde(default = "default_seed64")]
    seed: Seed64,
    #[serde(default)]
    chaos: ChaosConfig,
    #[serde(default)]
    fault_mode: FaultTapeMode,
    #[serde(skip)]
    trace_entries: Vec<TraceEntry>,
}

/// Final summary returned by [`SimCluster::run`].
#[derive(Debug, Clone)]
pub struct RunReport {
    /// Root simulation seed.
    pub seed: Seed64,
    /// Number of discrete events executed.
    pub steps: u64,
    /// Final logical simulation timestamp.
    pub sim_time_ns: SimTimeNs,
    /// Cumulative Wasm fuel consumed across all nodes.
    pub total_fuel: u64,
    /// All commits logged during the run.
    pub commits: Vec<CommitRecord>,
    /// All safety/invariant violations detected during the run.
    pub violations: Vec<InvariantViolation>,
    /// Stochastic faults recorded during the run (for `.detrepro` export or shrinking).
    pub recorded_faults: Vec<ScheduledFault>,
    /// Reachability hit counters.
    pub sometimes: SometimesSummary,
    /// Monotonic numeric/boolean guidance extrema observed during the run.
    pub guidance: GuidanceSummary,
    /// Binary trace entries (populated when `enable_trace_recording(true)` was set).
    pub trace_entries: Vec<TraceEntry>,
    /// Final cluster state BLAKE3 Merkle root.
    pub cluster_merkle_root: PageHash,
    /// Rolling BLAKE3 digest of the entire executed event trace.
    pub trace_hash: PageHash,
    /// Unique happens-before event causality pairs `(prev_kind, prev_node, curr_kind, curr_node)`.
    pub hb_novelty: BTreeSet<(u16, u16, u16, u16)>,
    /// Distinct Wasm bytecode branch-edge IDs reached during this run.
    pub cov_edges: BTreeSet<u32>,
}

/// Single-threaded discrete-event cluster simulator.
///
/// Keeps `fault_rng` isolated from `net_rng` and per-node RNGs so `ddmin` fault
/// removal does not perturb unrelated random draws.
pub struct SimCluster<N: SimNode> {
    /// Root simulation seed.
    pub seed: Seed64,
    /// Chaos, latency, and fuel configuration.
    pub chaos: ChaosConfig,
    /// Current logical virtual time.
    pub now: SimTimeNs,
    /// Total discrete steps executed since initialization.
    pub steps_executed: u64,
    /// Strictly monotonic next sequence ID for newly pushed events.
    pub next_seq: u64,
    /// Isolated PRNG governing network drops, delays, and client writes.
    pub net_rng: DetRng,
    /// Isolated PRNG governing stochastic partition and crash injection.
    pub fault_rng: DetRng,
    /// Current directed network connectivity matrix.
    pub matrix: PartitionMatrix,
    /// Cluster guest actors indexed by `NodeId.0`.
    pub nodes: Vec<N>,
    /// Per-node lifecycle status.
    pub lifecycle: Vec<NodeLifecycle>,
    /// Deterministic min-heap of pending [`ScheduledEvent`]s.
    pub queue: BinaryHeap<Reverse<ScheduledEvent>>,
    /// Chronological log of all protocol commits.
    pub commits: Vec<CommitRecord>,
    /// Highest committed `(term, node, val)` seen per key for split-brain detection.
    pub highest_committed_term_by_key: BTreeMap<i32, (i32, NodeId, i32)>,
    /// Detected safety violations.
    pub violations: Vec<InvariantViolation>,
    /// Monotonic counter for synthetic client write payloads.
    pub next_client_val: i32,
    /// Cumulative Wasm fuel consumed across all nodes.
    pub total_fuel: u64,
    /// Streaming BLAKE3 hasher over all executed events.
    pub trace_hasher: blake3::Hasher,
    /// Captured 80-byte `.dettrace` entries when `record_trace_entries` is enabled.
    pub trace_entries: Vec<TraceEntry>,
    /// Whether to buffer full [`TraceEntry`] records in memory.
    pub record_trace_entries: bool,
    last_merkle_root: [u8; 32],
    /// Active fault tape mode (`Record` vs `Replay`).
    pub fault_mode: FaultTapeMode,
    /// Faults scheduled during `Record` mode.
    pub recorded_faults: Vec<ScheduledFault>,
    /// Cursor into `FaultTapeMode::Replay` tape.
    pub replay_cursor: usize,
    /// Reachability counters for Antithesis-style "sometimes" checks.
    pub sometimes: SometimesSummary,
    /// Monotonic numeric/boolean guidance extrema observed during this run.
    pub guidance: GuidanceSummary,
    /// Distinct Wasm bytecode branch-edge IDs reached during this run.
    pub cov_edges: BTreeSet<u32>,
    /// Reference-counted CoW snapshot store for time-travel restore and shrinking.
    pub snapshots: SnapshotStore<SimStateSnapshot>,
    pctcp: PctcpState,
    urw: UrwState,
    /// Unique happens-before causality pairs observed during this run.
    pub hb_novelty: BTreeSet<(u16, u16, u16, u16)>,
    last_node_event: BTreeMap<u16, (u16, u16)>,
    last_global_event: Option<(u16, u16)>,
    trace_hashers: BTreeMap<SnapshotId, blake3::Hasher>,
}

impl<N: SimNode> SimCluster<N> {
    /// Initializes a cluster in [`FaultTapeMode::Record`], calls `init` on every node,
    /// and schedules staggered initial ticks at `10 + idx` ms.
    pub fn new(
        seed: Seed64,
        nodes: Vec<N>,
        chaos: ChaosConfig,
        bug_mode: i32,
    ) -> Result<Self, DetError> {
        Self::with_fault_mode(seed, nodes, chaos, bug_mode, FaultTapeMode::Record)
    }

    /// Initializes a cluster with an explicit [`FaultTapeMode`].
    pub fn with_fault_mode(
        seed: Seed64,
        nodes: Vec<N>,
        chaos: ChaosConfig,
        bug_mode: i32,
        fault_mode: FaultTapeMode,
    ) -> Result<Self, DetError> {
        let mut fault_mode = fault_mode;
        if let FaultTapeMode::ReplayAnchored(ref mut tape) = fault_mode {
            tape.sort_by_key(|f| (f.deliver_at, f.target.0));
        }
        let num_nodes = nodes.len() as u32;
        let pctcp = match chaos.scheduler {
            SchedulerMode::Pctcp { depth, .. } => {
                PctcpState::new(seed, num_nodes as usize, depth, 600)
            }
            SchedulerMode::Fifo | SchedulerMode::Urw { .. } => PctcpState::default(),
        };
        let urw = match chaos.scheduler {
            SchedulerMode::Urw { .. } => UrwState::new(seed, num_nodes as usize, 200),
            SchedulerMode::Fifo | SchedulerMode::Pctcp { .. } => UrwState::default(),
        };
        let mut cluster = Self {
            seed,
            chaos,
            now: SimTimeNs::ZERO,
            steps_executed: 0,
            next_seq: 0,
            net_rng: seed.derive_net_rng(),
            fault_rng: seed.derive_fault_rng(),
            matrix: PartitionMatrix::all_open(num_nodes),
            nodes,
            lifecycle: vec![NodeLifecycle::Running; num_nodes as usize],
            queue: BinaryHeap::new(),
            commits: Vec::new(),
            highest_committed_term_by_key: BTreeMap::new(),
            violations: Vec::new(),
            next_client_val: 100,
            total_fuel: 0,
            trace_hasher: blake3::Hasher::new(),
            trace_entries: Vec::new(),
            record_trace_entries: false,
            last_merkle_root: [0u8; 32],
            fault_mode,
            recorded_faults: Vec::new(),
            replay_cursor: 0,
            sometimes: SometimesSummary::default(),
            guidance: GuidanceSummary::default(),
            cov_edges: BTreeSet::new(),
            snapshots: SnapshotStore::new(),
            pctcp,
            urw,
            hb_novelty: BTreeSet::new(),
            last_node_event: BTreeMap::new(),
            last_global_event: None,
            trace_hashers: BTreeMap::new(),
        };

        for idx in 0..cluster.nodes.len() {
            let init_out = cluster.nodes[idx].call_init(num_nodes, bug_mode)?;
            cluster.account_fuel(&init_out);
            let id = NodeId(idx as u32);
            let inc = cluster.nodes[idx].incarnation();
            cluster.push_event(
                SimTimeNs::from_ms(10 + idx as u64),
                id,
                Some(inc),
                EventKind::Tick,
            );
        }

        Ok(cluster)
    }

    /// Toggles buffering of 80-byte [`TraceEntry`] records for `.dettrace` export.
    pub fn enable_trace_recording(&mut self, enabled: bool) {
        self.record_trace_entries = enabled;
    }

    /// Applies a recorded trace-prefix branch transition (`seed`, `net_rng`, `fault_rng`,
    /// `chaos`, and scheduler state) while preserving the active [`FaultTapeMode`] and
    /// `replay_cursor` for deterministic replay and fault-tape shrinking.
    pub fn apply_branch_replay(&mut self, branch_seed: Seed64, new_chaos: ChaosConfig) {
        self.seed = branch_seed;
        let mut hn = blake3::Hasher::new();
        hn.update(b"detwasm-branch-net-v1:");
        hn.update(&branch_seed.0.to_le_bytes());
        self.net_rng = DetRng::from_seed(*hn.finalize().as_bytes(), 0);

        let mut hf = blake3::Hasher::new();
        hf.update(b"detwasm-branch-fault-v1:");
        hf.update(&branch_seed.0.to_le_bytes());
        self.fault_rng = DetRng::from_seed(*hf.finalize().as_bytes(), 1);

        self.chaos = new_chaos;
        match self.chaos.scheduler {
            SchedulerMode::Pctcp { depth, .. } => {
                self.pctcp = PctcpState::new_at_step(
                    branch_seed,
                    self.nodes.len(),
                    depth,
                    self.steps_executed,
                    600,
                );
            }
            SchedulerMode::Urw { .. } => {
                self.urw = UrwState::new(branch_seed, self.nodes.len(), 200);
            }
            SchedulerMode::Fifo => {}
        }
    }

    /// Forks the simulator's network/fault RNG streams, swaps the active [`ChaosConfig`],
    /// and switches to [`FaultTapeMode::Record`] at the current quiescent step for
    /// deterministic trace-prefix branching.
    pub fn fork_branch(&mut self, branch_seed: Seed64, new_chaos: ChaosConfig) {
        self.apply_branch_replay(branch_seed, new_chaos);
        self.fault_mode = FaultTapeMode::Record;
        self.replay_cursor = 0;
    }

    /// Symmetrically isolates `target` from all other nodes in the cluster immediately.
    pub fn isolate_node_now(&mut self, target: NodeId) {
        let n = self.nodes.len() as u32;
        if target.0 >= n {
            return;
        }
        let seq = SeqId(self.next_seq);
        self.next_seq += 1;
        self.matrix.set_isolated(target, true);
        self.sometimes.hit("network_partitioned");
        self.sometimes.hit("partition_injected");
        self.record_trace(seq, target, trace_kind::PARTITION_ON, &[1]);
    }

    /// Immediately heals all active network partitions across the cluster.
    pub fn heal_all_partitions_now(&mut self) {
        let seq = SeqId(self.next_seq);
        self.next_seq += 1;
        self.matrix = PartitionMatrix::all_open(self.nodes.len() as u32);
        self.sometimes.hit("partition_healed");
        self.record_trace(
            seq,
            NodeId(u16::MAX as u32),
            trace_kind::PARTITION_OFF,
            &[0],
        );
    }

    /// Schedules an immediate deterministic crash + restart for `target` at the current virtual clock.
    pub fn schedule_crash_now(&mut self, target: NodeId, restart_delay_ms: u64) {
        if (target.0 as usize) >= self.nodes.len() {
            return;
        }
        self.push_event(
            self.now,
            target,
            None,
            EventKind::CrashNode { restart_delay_ms },
        );
    }

    /// Returns the number of nodes in the cluster.
    pub fn num_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Switches fault mode and resets `replay_cursor` to `0`.
    pub fn set_fault_mode(&mut self, mut mode: FaultTapeMode) {
        if let FaultTapeMode::ReplayAnchored(ref mut tape) = mode {
            tape.sort_by_key(|f| (f.deliver_at, f.target.0));
        }
        self.fault_mode = mode;
        self.replay_cursor = 0;
    }

    /// Enqueues a discrete event at `deliver_at` and returns its assigned [`SeqId`].
    pub fn push_event(
        &mut self,
        deliver_at: SimTimeNs,
        target: NodeId,
        target_incarnation: Option<IncarnationId>,
        kind: EventKind,
    ) -> SeqId {
        let seq_id = SeqId(self.next_seq);
        self.next_seq += 1;
        self.queue.push(Reverse(ScheduledEvent {
            deliver_at,
            seq_id,
            target,
            target_incarnation,
            kind,
        }));
        seq_id
    }

    fn record_trace(&mut self, seq: SeqId, target: NodeId, kind: u16, payload_bytes: &[u8]) {
        let h = blake3::hash(payload_bytes);
        let mut payload_hash = [0u8; 16];
        payload_hash.copy_from_slice(&h.as_bytes()[..16]);

        self.trace_hasher.update(&self.now.0.to_le_bytes());
        self.trace_hasher.update(&seq.0.to_le_bytes());
        self.trace_hasher.update(&target.0.to_le_bytes());
        self.trace_hasher.update(&kind.to_le_bytes());
        self.trace_hasher
            .update(&(payload_bytes.len() as u32).to_le_bytes());
        self.trace_hasher.update(payload_bytes);

        let cur_node = target.0 as u16;
        if let Some((pk, pn)) = self.last_node_event.insert(cur_node, (kind, cur_node)) {
            self.hb_novelty.insert((pk, pn, kind, cur_node));
        }
        if let Some((gk, gn)) = self.last_global_event.replace((kind, cur_node))
            && (gn != cur_node || gk != kind)
        {
            self.hb_novelty.insert((gk, gn, kind, cur_node));
        }

        if self.record_trace_entries {
            self.trace_entries.push(TraceEntry {
                sim_time_ns: self.now.0,
                seq_id: seq.0,
                node_id: target.0 as u16,
                event_kind: kind,
                flags: 0,
                payload_ref: 0,
                payload_hash,
                state_merkle_root: self.last_merkle_root,
            });
        }
    }

    fn drain_outbox(&mut self, src: NodeId, seq: SeqId, outbox: HostOutbox) {
        let num_nodes = self.nodes.len() as u32;
        for msg in outbox.sent_msgs {
            // Isolate malformed guest destinations: never allow out-of-range NodeId to panic host.
            if msg.dst.0 >= num_nodes {
                continue;
            }
            if !self.matrix.is_open(src, msg.dst) {
                continue;
            }
            if self.net_rng.chance_ppm(self.chaos.drop_prob_ppm) {
                continue;
            }
            let delay_ms = self
                .net_rng
                .gen_range_u64(self.chaos.min_delay_ms, self.chaos.max_delay_ms);
            let deliver_at = self.now.saturating_add(delay_ms.saturating_mul(1_000_000));
            let dst = msg.dst;
            self.push_event(deliver_at, dst, None, EventKind::DeliverMsg(msg));
        }

        for (term, key, val) in outbox.commits {
            self.sometimes.hit("commit_recorded");
            let mut p = [0u8; 12];
            p[0..4].copy_from_slice(&term.to_le_bytes());
            p[4..8].copy_from_slice(&key.to_le_bytes());
            p[8..12].copy_from_slice(&val.to_le_bytes());
            self.record_trace(seq, src, trace_kind::COMMIT, &p);

            if let Some(&(hi_term, hi_node, hi_val)) = self.highest_committed_term_by_key.get(&key)
            {
                if term < hi_term {
                    self.record_trace(seq, src, trace_kind::VIOLATION, &p);
                    self.violations.push(InvariantViolation {
                        kind: "STALE_LEADER_SPLIT_BRAIN".to_string(),
                        sim_time_ns: self.now,
                        seq_id: seq,
                        message: format!(
                            "Node {} committed key={} val={} in stale term={} AFTER Node {} already committed val={} in higher term={} at t={}ms",
                            src.0, key, val, term, hi_node.0, hi_val, hi_term, self.now.as_ms()
                        ),
                    });
                } else if term == hi_term && val != hi_val && src != hi_node {
                    self.record_trace(seq, src, trace_kind::VIOLATION, &p);
                    self.violations.push(InvariantViolation {
                        kind: "SAME_TERM_SPLIT_BRAIN".to_string(),
                        sim_time_ns: self.now,
                        seq_id: seq,
                        message: format!(
                            "Node {} committed key={} val={} in term={} conflicting with Node {}'s val={} in the same term at t={}ms",
                            src.0, key, val, term, hi_node.0, hi_val, self.now.as_ms()
                        ),
                    });
                }
            }
            let replace = match self.highest_committed_term_by_key.get(&key) {
                Some(&(hi_term, _, _)) => term >= hi_term,
                None => true,
            };
            if replace {
                self.highest_committed_term_by_key
                    .insert(key, (term, src, val));
            }
            self.commits.push(CommitRecord {
                sim_time_ns: self.now,
                seq_id: seq,
                node: src,
                term,
                key,
                val,
            });
        }

        for id in outbox.sometimes_hits {
            self.sometimes.hit(&id);
        }
        for id in outbox.always_violations {
            self.record_trace(seq, src, trace_kind::VIOLATION, id.as_bytes());
            self.violations.push(InvariantViolation {
                kind: format!("ALWAYS_VIOLATION:{id}"),
                sim_time_ns: self.now,
                seq_id: seq,
                message: format!("guest always!(`{id}`) evaluated to false on node {}", src.0),
            });
        }
        for hit in outbox.guidance_hits {
            self.guidance.record(&hit, self.steps_executed, self.now);
        }
        for edge in outbox.cov_edges {
            self.cov_edges.insert(edge);
        }
        for (site_id, dist) in outbox.cmp_distances {
            let id = format!("wasm_cmp_{site_id}");
            let clamped = dist.min(i64::MAX as u64) as i64;
            let hit = GuidanceHit::Numeric {
                id,
                maximize: false,
                left: clamped,
                right: 0,
            };
            self.guidance.record(&hit, self.steps_executed, self.now);
        }

        for id in outbox.unreachable_hits {
            self.record_trace(seq, src, trace_kind::VIOLATION, id.as_bytes());
            self.violations.push(InvariantViolation {
                kind: format!("UNREACHABLE_HIT:{id}"),
                sim_time_ns: self.now,
                seq_id: seq,
                message: format!("guest unreachable!(`{id}`) reached on node {}", src.0),
            });
        }
    }

    fn inject_replay_faults_for_step(&mut self, current_step: u64) -> Result<(), DetError> {
        let mut to_enqueue = Vec::new();
        match self.fault_mode {
            FaultTapeMode::Record => {}
            FaultTapeMode::Replay(ref tape) => {
                while self.replay_cursor < tape.len()
                    && tape[self.replay_cursor].trigger_step <= current_step
                {
                    to_enqueue.push(tape[self.replay_cursor].clone());
                    self.replay_cursor += 1;
                }
            }
            FaultTapeMode::ReplayAnchored(ref tape) => {
                while self.replay_cursor < tape.len()
                    && tape[self.replay_cursor].deliver_at <= self.now
                {
                    to_enqueue.push(tape[self.replay_cursor].clone());
                    self.replay_cursor += 1;
                }
            }
        }
        for sf in to_enqueue {
            let idx = sf.target.0 as usize;
            if idx >= self.nodes.len() {
                return Err(DetError::Simulation(format!(
                    "replay fault targets invalid NodeId({}) for cluster of {} nodes",
                    sf.target.0,
                    self.nodes.len()
                )));
            }
            let deliver_at = sf.deliver_at.max(self.now);
            match sf.op {
                FaultOp::PartitionNode { isolated } => {
                    self.push_event(
                        deliver_at,
                        sf.target,
                        None,
                        EventKind::PartitionNode { isolated },
                    );
                }
                FaultOp::CrashNode { restart_delay_ms } => {
                    let inc = self.nodes[idx].incarnation();
                    self.push_event(
                        deliver_at,
                        sf.target,
                        Some(inc),
                        EventKind::CrashNode { restart_delay_ms },
                    );
                }
            }
        }
        Ok(())
    }

    fn enqueue_due_anchored_faults(&mut self) -> Result<(), DetError> {
        let horizon = self.queue.peek().map(|Reverse(ev)| ev.deliver_at);
        let mut to_enqueue = Vec::new();
        if let FaultTapeMode::ReplayAnchored(ref tape) = self.fault_mode {
            while self.replay_cursor < tape.len() {
                let due = match horizon {
                    Some(next_ts) => tape[self.replay_cursor].deliver_at <= next_ts,
                    None => true,
                };
                if !due {
                    break;
                }
                to_enqueue.push(tape[self.replay_cursor].clone());
                self.replay_cursor += 1;
            }
        }
        for sf in to_enqueue {
            let idx = sf.target.0 as usize;
            if idx >= self.nodes.len() {
                return Err(DetError::Simulation(format!(
                    "replay fault targets invalid NodeId({}) for cluster of {} nodes",
                    sf.target.0,
                    self.nodes.len()
                )));
            }
            let deliver_at = sf.deliver_at.max(self.now);
            match sf.op {
                FaultOp::PartitionNode { isolated } => {
                    self.push_event(
                        deliver_at,
                        sf.target,
                        None,
                        EventKind::PartitionNode { isolated },
                    );
                }
                FaultOp::CrashNode { restart_delay_ms } => {
                    let inc = self.nodes[idx].incarnation();
                    self.push_event(
                        deliver_at,
                        sf.target,
                        Some(inc),
                        EventKind::CrashNode { restart_delay_ms },
                    );
                }
            }
        }
        Ok(())
    }

    fn pop_next_event(&mut self) -> Option<ScheduledEvent> {
        match self.chaos.scheduler {
            SchedulerMode::Fifo => self.queue.pop().map(|Reverse(ev)| ev),
            SchedulerMode::Pctcp { window_ms, .. } => {
                let first = self.queue.pop()?.0;
                let window_end = first
                    .deliver_at
                    .max(self.now)
                    .saturating_add(window_ms.saturating_mul(1_000_000));
                let mut candidates = vec![first];
                while let Some(Reverse(peek)) = self.queue.peek() {
                    if peek.deliver_at <= window_end {
                        candidates.push(self.queue.pop().unwrap().0);
                    } else {
                        break;
                    }
                }
                let mut best_idx = 0usize;
                let mut best_key = (
                    self.pctcp.priority_of(candidates[0].target),
                    Reverse(candidates[0].deliver_at),
                    Reverse(candidates[0].seq_id),
                );
                for (i, c) in candidates.iter().enumerate().skip(1) {
                    let key = (
                        self.pctcp.priority_of(c.target),
                        Reverse(c.deliver_at),
                        Reverse(c.seq_id),
                    );
                    if key > best_key {
                        best_key = key;
                        best_idx = i;
                    }
                }
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates {
                    self.queue.push(Reverse(rem));
                }
                Some(chosen)
            }
            SchedulerMode::Urw { window_ms } => {
                let first = self.queue.pop()?.0;
                let window_end = first
                    .deliver_at
                    .max(self.now)
                    .saturating_add(window_ms.saturating_mul(1_000_000));
                let mut candidates = vec![first];
                while let Some(Reverse(peek)) = self.queue.peek() {
                    if peek.deliver_at <= window_end {
                        candidates.push(self.queue.pop().unwrap().0);
                    } else {
                        break;
                    }
                }
                let best_idx = self.urw.pick_index(&candidates, &self.lifecycle);
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates {
                    self.queue.push(Reverse(rem));
                }
                Some(chosen)
            }
        }
    }

    /// Returns all invariant violations recorded so far in this simulation.
    pub fn violations(&self) -> &[InvariantViolation] {
        &self.violations
    }

    /// Pops and executes the next earliest discrete event in the cluster queue.
    ///
    /// Returns `Ok(false)` when the event queue is empty.
    pub fn step_once(&mut self) -> Result<bool, DetError> {
        self.enqueue_due_anchored_faults()?;
        let Some(mut ev) = self.pop_next_event() else {
            return Ok(false);
        };
        if ev.deliver_at < self.now {
            ev.deliver_at = self.now;
        }
        self.now = ev.deliver_at;
        let idx = ev.target.0 as usize;
        if idx >= self.nodes.len() {
            return Err(DetError::Simulation(format!(
                "invalid event target NodeId({}) for cluster of {} nodes",
                ev.target.0,
                self.nodes.len()
            )));
        }
        let current_step = self.steps_executed;
        self.steps_executed += 1;

        // Fence stale events scheduled under a prior incarnation before a crash/restart.
        if let Some(expected_inc) = ev.target_incarnation
            && self.nodes[idx].incarnation() != expected_inc
        {
            self.sometimes.hit("stale_event_dropped");
            self.record_trace(ev.seq_id, ev.target, trace_kind::STALE_DROPPED, &[]);
            self.inject_replay_faults_for_step(current_step)?;
            return Ok(true);
        }
        if self.lifecycle[idx] == NodeLifecycle::Running {
            match self.chaos.scheduler {
                SchedulerMode::Pctcp { .. } => self.pctcp.on_step(current_step, ev.target),
                SchedulerMode::Urw { .. } => self.urw.on_step(ev.target),
                SchedulerMode::Fifo => {}
            }
        }

        match ev.kind {
            EventKind::Tick => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if ev.target_incarnation.is_some() {
                        self.sometimes.hit("stale_event_dropped");
                        self.record_trace(ev.seq_id, ev.target, trace_kind::STALE_DROPPED, &[]);
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                self.record_trace(ev.seq_id, ev.target, trace_kind::TICK, &[]);
                let (outcome, outbox) =
                    self.nodes[idx].call_tick(self.now, self.chaos.fuel_per_step)?;
                self.account_fuel(&outcome);
                self.drain_outbox(ev.target, ev.seq_id, outbox);

                let inc = self.nodes[idx].incarnation();
                let next_tick = self
                    .now
                    .saturating_add(self.chaos.tick_interval_ms.saturating_mul(1_000_000));
                self.push_event(next_tick, ev.target, Some(inc), EventKind::Tick);

                // Client workload uses `net_rng` (not `fault_rng`) so fault replay/shrinking keeps workload identical.
                if self.net_rng.chance_ppm(self.chaos.client_write_prob_ppm) {
                    let val = self.next_client_val;
                    self.next_client_val += 1;
                    self.push_event(
                        self.now.saturating_add(1_000_000),
                        ev.target,
                        Some(inc),
                        EventKind::ClientWrite { key: 1, val },
                    );
                }

                // Stochastic fault injection ONLY in Record mode (Replay mode uses explicit tape).
                if matches!(self.fault_mode, FaultTapeMode::Record) {
                    if self.fault_rng.chance_ppm(self.chaos.partition_prob_ppm) {
                        let isolated = self.fault_rng.chance_ppm(500_000);
                        let deliver_at = self.now.saturating_add(2_000_000);
                        self.recorded_faults.push(ScheduledFault {
                            trigger_step: current_step,
                            deliver_at,
                            target: ev.target,
                            op: FaultOp::PartitionNode { isolated },
                        });
                        self.push_event(
                            deliver_at,
                            ev.target,
                            None,
                            EventKind::PartitionNode { isolated },
                        );
                    }

                    if self.fault_rng.chance_ppm(self.chaos.crash_prob_ppm) {
                        let restart_delay_ms = self.fault_rng.gen_range_u64(40, 120);
                        let deliver_at = self.now.saturating_add(3_000_000);
                        self.recorded_faults.push(ScheduledFault {
                            trigger_step: current_step,
                            deliver_at,
                            target: ev.target,
                            op: FaultOp::CrashNode { restart_delay_ms },
                        });
                        self.push_event(
                            deliver_at,
                            ev.target,
                            Some(inc),
                            EventKind::CrashNode { restart_delay_ms },
                        );
                    }
                }
            }
            EventKind::DeliverMsg(msg) => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if ev.target_incarnation.is_some() {
                        self.sometimes.hit("stale_event_dropped");
                        self.record_trace(ev.seq_id, ev.target, trace_kind::STALE_DROPPED, &[]);
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                let mut p = [0u8; 20];
                p[0..4].copy_from_slice(&msg.src.0.to_le_bytes());
                p[4..8].copy_from_slice(&msg.msg_type.to_le_bytes());
                p[8..12].copy_from_slice(&msg.term.to_le_bytes());
                p[12..16].copy_from_slice(&msg.key.to_le_bytes());
                p[16..20].copy_from_slice(&msg.val.to_le_bytes());
                self.record_trace(ev.seq_id, ev.target, trace_kind::DELIVER_MSG, &p);
                let (outcome, outbox) =
                    self.nodes[idx].call_msg(self.now, &msg, self.chaos.fuel_per_step)?;
                self.account_fuel(&outcome);
                self.drain_outbox(ev.target, ev.seq_id, outbox);
            }
            EventKind::ClientWrite { key, val } => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if ev.target_incarnation.is_some() {
                        self.sometimes.hit("stale_event_dropped");
                        self.record_trace(ev.seq_id, ev.target, trace_kind::STALE_DROPPED, &[]);
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                let mut p = [0u8; 8];
                p[0..4].copy_from_slice(&key.to_le_bytes());
                p[4..8].copy_from_slice(&val.to_le_bytes());
                self.record_trace(ev.seq_id, ev.target, trace_kind::CLIENT_WRITE, &p);
                let (outcome, outbox) = self.nodes[idx].call_client_write(
                    self.now,
                    key,
                    val,
                    self.chaos.fuel_per_step,
                )?;
                self.account_fuel(&outcome);
                self.drain_outbox(ev.target, ev.seq_id, outbox);
            }
            EventKind::PartitionNode { isolated } => {
                if isolated {
                    self.sometimes.hit("partition_injected");
                }
                self.record_trace(
                    ev.seq_id,
                    ev.target,
                    if isolated {
                        trace_kind::PARTITION_ON
                    } else {
                        trace_kind::PARTITION_OFF
                    },
                    &[u8::from(isolated)],
                );
                self.matrix.set_isolated(ev.target, isolated);
            }
            EventKind::CrashNode { restart_delay_ms } => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                self.sometimes.hit("node_crashed");
                self.record_trace(
                    ev.seq_id,
                    ev.target,
                    trace_kind::NODE_CRASH,
                    &restart_delay_ms.to_le_bytes(),
                );
                self.lifecycle[idx] = NodeLifecycle::Crashed;
                self.push_event(
                    self.now
                        .saturating_add(restart_delay_ms.saturating_mul(1_000_000)),
                    ev.target,
                    None,
                    EventKind::RestartNode,
                );
            }
            EventKind::RestartNode => {
                if self.lifecycle[idx] != NodeLifecycle::Crashed {
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                self.sometimes.hit("node_restarted");
                self.record_trace(ev.seq_id, ev.target, trace_kind::NODE_RESTART, &[]);
                let next_inc = self.nodes[idx].incarnation().next();
                let new_rng = self.seed.derive_node_rng(ev.target, next_inc);
                self.nodes[idx].simulate_crash_and_restart(next_inc, new_rng)?;
                self.lifecycle[idx] = NodeLifecycle::Running;
                self.push_event(
                    self.now.saturating_add(5_000_000),
                    ev.target,
                    Some(next_inc),
                    EventKind::Tick,
                );
            }
        }
        self.inject_replay_faults_for_step(current_step)?;
        Ok(true)
    }

    fn account_fuel(&mut self, outcome: &StepOutcome) {
        match outcome {
            StepOutcome::Completed { consumed_fuel }
            | StepOutcome::FuelExhausted { consumed_fuel }
            | StepOutcome::Trapped { consumed_fuel, .. } => {
                self.total_fuel = self.total_fuel.saturating_add(*consumed_fuel);
            }
        }
    }

    /// Executes up to `max_steps` events, optionally halting on the first invariant violation,
    /// and returns a [`RunReport`] with the final cluster Merkle root and trace digest.
    pub fn run(&mut self, max_steps: u64, stop_on_violation: bool) -> Result<RunReport, DetError> {
        self.run_with_probe(max_steps, stop_on_violation, |_, _, _, _| {})
    }

    /// Executes up to `max_steps` events while invoking a strictly host-side `on_step`
    /// callback after each event with `(step_index, sim_time_ns, last_trace_entry, nodes)`.
    ///
    /// Because `on_step` runs exclusively on the host between discrete events, read-only
    /// inspection of guest memory or globals produces zero fuel, RNG, or schedule perturbation.
    pub fn run_with_probe<F>(
        &mut self,
        max_steps: u64,
        stop_on_violation: bool,
        mut on_step: F,
    ) -> Result<RunReport, DetError>
    where
        F: FnMut(u64, SimTimeNs, &[TraceEntry], &mut [N]),
    {
        let mut steps = 0;
        while steps < max_steps {
            let prev_trace_len = self.trace_entries.len();
            if !self.step_once()? {
                break;
            }
            steps += 1;
            let step_entries = &self.trace_entries[prev_trace_len..];
            on_step(steps, self.now, step_entries, &mut self.nodes);
            if stop_on_violation && !self.violations.is_empty() {
                break;
            }
        }
        let (snap_id, _) = self.snapshot(None)?;
        let root = self.snapshots.get(snap_id).unwrap().cluster_hash;
        self.release_snapshot(snap_id);

        Ok(RunReport {
            seed: self.seed,
            steps,
            sim_time_ns: self.now,
            total_fuel: self.total_fuel,
            commits: self.commits.clone(),
            violations: self.violations.clone(),
            recorded_faults: self.recorded_faults.clone(),
            sometimes: self.sometimes.clone(),
            guidance: self.guidance.clone(),
            trace_entries: self.trace_entries.clone(),
            cluster_merkle_root: root,
            trace_hash: PageHash(*self.trace_hasher.finalize().as_bytes()),
            hb_novelty: self.hb_novelty.clone(),
            cov_edges: self.cov_edges.clone(),
        })
    }

    /// Captures an atomic multi-node CoW snapshot into [`Self::snapshots`].
    ///
    /// Returns `(snapshot_id, total_dirty_4k_pages)`. Fails if any node is non-quiescent.
    pub fn snapshot(
        &mut self,
        parent: Option<SnapshotId>,
    ) -> Result<(SnapshotId, usize), DetError> {
        let mut node_snaps = Vec::with_capacity(self.nodes.len());
        let mut total_dirty_pages = 0usize;
        for node in &mut self.nodes {
            if !node.is_quiescent() {
                return Err(DetError::Snapshot("node is not quiescent".to_string()));
            }
            let (ns, dirty) = node.capture_snapshot()?;
            total_dirty_pages += dirty;
            node_snaps.push(ns);
        }

        let mut events: Vec<ScheduledEvent> =
            self.queue.iter().map(|Reverse(e)| e.clone()).collect();
        events.sort();

        let sim_state = SimStateSnapshot {
            now: self.now,
            steps_executed: self.steps_executed,
            next_seq: self.next_seq,
            net_rng: self.net_rng.snapshot(),
            fault_rng: self.fault_rng.snapshot(),
            matrix: self.matrix.clone(),
            lifecycle: self.lifecycle.clone(),
            events,
            commits: self.commits.clone(),
            highest_committed_term_by_key: self.highest_committed_term_by_key.clone(),
            next_client_val: self.next_client_val,
            total_fuel: self.total_fuel,
            recorded_faults: self.recorded_faults.clone(),
            replay_cursor: self.replay_cursor,
            sometimes: self.sometimes.clone(),
            guidance: self.guidance.clone(),
            cov_edges: self.cov_edges.clone(),
            violations: self.violations.clone(),
            trace_entries_len: self.trace_entries.len(),
            last_merkle_root: self.last_merkle_root,
            pctcp: self.pctcp.clone(),
            urw: self.urw.clone(),
            hb_novelty: self.hb_novelty.clone(),
            last_node_event: self.last_node_event.clone(),
            last_global_event: self.last_global_event,
            cov_prev_locs: self.nodes.iter().map(|n| n.cov_prev_loc()).collect(),
            seed: self.seed,
            chaos: self.chaos.clone(),
            fault_mode: self.fault_mode.clone(),
            trace_entries: if self.record_trace_entries {
                self.trace_entries.clone()
            } else {
                Vec::new()
            },
        };

        let id = self
            .snapshots
            .insert(parent, self.now, node_snaps, sim_state);
        if let Some(snap) = self.snapshots.get(id) {
            self.last_merkle_root = snap.cluster_hash.0;
        }
        self.trace_hashers.insert(id, self.trace_hasher.clone());
        Ok((id, total_dirty_pages))
    }

    /// Computes a canonical BLAKE3 digest of the **semantic distributed protocol state** at
    /// `snap_id` for explicit-state model checking deduplication (`detwasm explore`).
    ///
    /// Hashes each node's 4 KiB linear-memory + global Merkle root, node lifecycles, network
    /// partition topology, committed protocol records, and sorted pending wire messages — while
    /// intentionally **excluding** PRNG cursors, `steps_executed`, `next_seq`, virtual timestamps,
    /// and trace buffer lengths so isomorphic executions collapse to the exact same fingerprint.
    /// Releases a snapshot from [`Self::snapshots`] and prunes its cached `trace_hasher` if evicted.
    pub fn release_snapshot(&mut self, id: SnapshotId) -> bool {
        let evicted = self.snapshots.release(id);
        if evicted {
            self.trace_hashers.remove(&id);
        }
        evicted
    }

    /// Computes a canonical BLAKE3 digest of the semantic distributed protocol state at `snap_id`.
    pub fn protocol_state_hash(&self, snap_id: SnapshotId) -> Option<PageHash> {
        let snap = self.snapshots.get(snap_id)?;
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-protocol-state-v2:");
        h.update(&(snap.nodes.len() as u32).to_le_bytes());
        for ns in snap.nodes.iter() {
            h.update(&ns.node_id.0.to_le_bytes());
            h.update(&ns.memory.root_hash.0);
            h.update(&(ns.globals.len() as u32).to_le_bytes());
            for (gname, gval) in ns.globals.iter() {
                h.update(&(gname.len() as u32).to_le_bytes());
                h.update(gname.as_bytes());
                match gval {
                    detwasm_types::DetVal::I32(v) => {
                        h.update(&[1]);
                        h.update(&v.to_le_bytes());
                    }
                    detwasm_types::DetVal::I64(v) => {
                        h.update(&[2]);
                        h.update(&v.to_le_bytes());
                    }
                    detwasm_types::DetVal::F32Bits(v) => {
                        h.update(&[3]);
                        h.update(&v.to_le_bytes());
                    }
                    detwasm_types::DetVal::F64Bits(v) => {
                        h.update(&[4]);
                        h.update(&v.to_le_bytes());
                    }
                    detwasm_types::DetVal::V128Bits(v) => {
                        h.update(&[5]);
                        h.update(&v.to_le_bytes());
                    }
                }
            }
            h.update(&(ns.tables.len() as u32).to_le_bytes());
            for (tname, tsnap) in ns.tables.iter() {
                h.update(&(tname.len() as u32).to_le_bytes());
                h.update(tname.as_bytes());
                h.update(&tsnap.size.to_le_bytes());
                h.update(&(tsnap.slots.len() as u32).to_le_bytes());
                for slot in &tsnap.slots {
                    match slot {
                        Some(idx) => {
                            h.update(&[1]);
                            h.update(&idx.to_le_bytes());
                        }
                        None => {
                            h.update(&[0]);
                        }
                    }
                }
            }
        }
        let st = snap.sim_state.as_ref();
        for lc in &st.lifecycle {
            let tag: u8 = match lc {
                NodeLifecycle::Running => 1,
                NodeLifecycle::Crashed => 2,
            };
            h.update(&[tag]);
        }
        let num_nodes = snap.nodes.len();
        for i in 0..num_nodes {
            for j in 0..num_nodes {
                let b = u8::from(!st.matrix.is_open(NodeId(i as u32), NodeId(j as u32)));
                h.update(&[b]);
            }
        }
        let mut canon_commits: Vec<(u32, i32, i32, i32)> = st
            .commits
            .iter()
            .map(|c| (c.node.0, c.term, c.key, c.val))
            .collect();
        canon_commits.sort_unstable();
        h.update(&(canon_commits.len() as u64).to_le_bytes());
        for (node, term, key, val) in canon_commits {
            h.update(&node.to_le_bytes());
            h.update(&term.to_le_bytes());
            h.update(&key.to_le_bytes());
            h.update(&val.to_le_bytes());
        }
        h.update(&(st.violations.len() as u64).to_le_bytes());
        for v in &st.violations {
            h.update(&(v.kind.len() as u32).to_le_bytes());
            h.update(v.kind.as_bytes());
        }
        let mut pending_semantic: Vec<(u8, u32, u64, i32, i32, i32, i32)> = st
            .events
            .iter()
            .filter(|ev| {
                if let Some(exp_inc) = ev.target_incarnation {
                    snap.nodes
                        .get(ev.target.0 as usize)
                        .is_some_and(|n| n.incarnation == exp_inc)
                } else {
                    true
                }
            })
            .filter_map(|ev| match &ev.kind {
                EventKind::DeliverMsg(m) => Some((
                    1,
                    ev.target.0,
                    u64::from(m.src.0),
                    m.msg_type,
                    m.term,
                    m.key,
                    m.val,
                )),
                EventKind::ClientWrite { key, val } => Some((2, ev.target.0, 0, 0, 0, *key, *val)),
                EventKind::CrashNode { restart_delay_ms } => {
                    Some((3, ev.target.0, *restart_delay_ms, 0, 0, 0, 0))
                }
                EventKind::RestartNode => Some((4, ev.target.0, 0, 0, 0, 0, 0)),
                EventKind::PartitionNode { isolated } => {
                    Some((5, ev.target.0, u64::from(*isolated), 0, 0, 0, 0))
                }
                EventKind::Tick => None,
            })
            .collect();
        pending_semantic.sort_unstable();
        h.update(&(pending_semantic.len() as u64).to_le_bytes());
        for (tag, tgt, a, b, c, d, e) in pending_semantic {
            h.update(&[tag]);
            h.update(&tgt.to_le_bytes());
            h.update(&a.to_le_bytes());
            h.update(&b.to_le_bytes());
            h.update(&c.to_le_bytes());
            h.update(&d.to_le_bytes());
            h.update(&e.to_le_bytes());
        }
        Some(PageHash(*h.finalize().as_bytes()))
    }

    /// Rewinds the entire cluster (nodes, event queue, clocks, PRNGs, partitions, and counters)
    /// to a previously captured [`SnapshotId`].
    pub fn restore(&mut self, target_id: SnapshotId) -> Result<usize, DetError> {
        let snap = self
            .snapshots
            .get(target_id)
            .ok_or_else(|| DetError::Snapshot(format!("unknown snapshot {target_id:?}")))?
            .clone();

        let mut patched_pages = 0usize;
        for (node, ns) in self.nodes.iter_mut().zip(snap.nodes.iter()) {
            patched_pages += node.restore_snapshot(ns)?;
        }

        let st = snap.sim_state.as_ref();
        self.now = st.now;
        self.steps_executed = st.steps_executed;
        self.next_seq = st.next_seq;
        self.net_rng = DetRng::restore(&st.net_rng);
        self.fault_rng = DetRng::restore(&st.fault_rng);
        self.matrix = st.matrix.clone();
        self.lifecycle = st.lifecycle.clone();
        self.queue = st.events.iter().cloned().map(Reverse).collect();
        self.commits = st.commits.clone();
        self.highest_committed_term_by_key = st.highest_committed_term_by_key.clone();
        self.next_client_val = st.next_client_val;
        self.total_fuel = st.total_fuel;
        self.recorded_faults = st.recorded_faults.clone();
        self.replay_cursor = st.replay_cursor;
        self.sometimes = st.sometimes.clone();
        self.guidance = st.guidance.clone();
        self.cov_edges = st.cov_edges.clone();
        self.seed = st.seed;
        self.chaos = st.chaos.clone();
        self.fault_mode = st.fault_mode.clone();
        self.violations = st.violations.clone();
        if self.record_trace_entries || !st.trace_entries.is_empty() {
            self.trace_entries = st.trace_entries.clone();
        } else {
            self.trace_entries.truncate(st.trace_entries_len);
        }
        self.last_merkle_root = snap.cluster_hash.0;
        self.pctcp = st.pctcp.clone();
        self.urw = st.urw.clone();
        self.hb_novelty = st.hb_novelty.clone();
        self.last_node_event = st.last_node_event.clone();
        self.last_global_event = st.last_global_event;
        for (node, &prev) in self.nodes.iter_mut().zip(st.cov_prev_locs.iter()) {
            node.set_cov_prev_loc(prev);
        }
        if let Some(h) = self.trace_hashers.get(&target_id) {
            self.trace_hasher = h.clone();
        }
        Ok(patched_pages)
    }

    /// Returns the default crash classification used for injected power-loss faults.
    pub fn crash_reason_stub() -> CrashReason {
        CrashReason::InjectedPowerLoss
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use detwasm_snap::PageTree;
    use std::sync::Arc;

    struct MockNode {
        id: NodeId,
        inc: IncarnationId,
        rng: DetRng,
        msg_key_to_send: i32,
        dst_override: Option<NodeId>,
        commit_term: Option<i32>,
        delivered: Vec<NetMessage>,
        quiescent: bool,
    }

    impl MockNode {
        fn new(id: NodeId, seed: Seed64, msg_key_to_send: i32) -> Self {
            Self {
                id,
                inc: IncarnationId(0),
                rng: seed.derive_node_rng(id, IncarnationId(0)),
                msg_key_to_send,
                dst_override: None,
                commit_term: None,
                delivered: Vec::new(),
                quiescent: true,
            }
        }
    }

    impl SimNode for MockNode {
        fn node_id(&self) -> NodeId {
            self.id
        }
        fn incarnation(&self) -> IncarnationId {
            self.inc
        }
        fn is_quiescent(&self) -> bool {
            self.quiescent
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
                out.sent_msgs.push(NetMessage {
                    src: self.id,
                    dst: self.dst_override.unwrap_or(NodeId(1)),
                    msg_type: 1,
                    term: 1,
                    key: self.msg_key_to_send,
                    val: 99,
                });
            }
            if let Some(term) = self.commit_term {
                out.commits.push((term, 1, self.id.0 as i32));
            }
            Ok((StepOutcome::Completed { consumed_fuel: 10 }, out))
        }
        fn call_msg(
            &mut self,
            _now: SimTimeNs,
            msg: &NetMessage,
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
            self.delivered.push(msg.clone());
            Ok((
                StepOutcome::Completed { consumed_fuel: 5 },
                HostOutbox::default(),
            ))
        }
        fn call_client_write(
            &mut self,
            _now: SimTimeNs,
            key: i32,
            val: i32,
            _fuel: u64,
        ) -> Result<(StepOutcome, HostOutbox), DetError> {
            let mut out = HostOutbox::default();
            if let Some(term) = self.commit_term {
                out.commits.push((term, key, val));
            }
            Ok((StepOutcome::Completed { consumed_fuel: 5 }, out))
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

    fn quiet_chaos() -> ChaosConfig {
        ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        }
    }

    #[test]
    fn trace_hash_and_entries_capture_delivered_message_key() {
        let chaos = quiet_chaos();
        let seed = Seed64(11);
        let mut c1 = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            chaos.clone(),
            0,
        )
        .unwrap();
        c1.enable_trace_recording(true);
        let r1 = c1.run(10, false).unwrap();

        let mut c2 = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 2),
                MockNode::new(NodeId(1), seed, 2),
            ],
            chaos,
            0,
        )
        .unwrap();
        c2.enable_trace_recording(true);
        let r2 = c2.run(10, false).unwrap();

        assert_ne!(
            r1.trace_hash, r2.trace_hash,
            "differing DeliverMsg.key MUST change trace_hash"
        );
        let d1 = r1
            .trace_entries
            .iter()
            .find(|e| e.event_kind == trace_kind::DELIVER_MSG)
            .expect("must have DeliverMsg trace entry");
        let d2 = r2
            .trace_entries
            .iter()
            .find(|e| e.event_kind == trace_kind::DELIVER_MSG)
            .expect("must have DeliverMsg trace entry");
        assert_ne!(d1.payload_hash, d2.payload_hash);
    }

    #[test]
    fn incarnation_fencing_drops_stale_events_after_crash() {
        let seed = Seed64(22);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.enable_trace_recording(true);
        c.push_event(
            SimTimeNs::from_ms(5),
            NodeId(1),
            Some(IncarnationId(0)),
            EventKind::CrashNode {
                restart_delay_ms: 1,
            },
        );
        c.push_event(
            SimTimeNs::from_ms(8),
            NodeId(1),
            Some(IncarnationId(0)),
            EventKind::ClientWrite { key: 7, val: 42 },
        );
        let rep = c.run(12, false).unwrap();
        assert!(
            rep.trace_entries
                .iter()
                .any(|e| e.event_kind == trace_kind::STALE_DROPPED),
            "stale incarnation event must be dropped and traced"
        );
    }

    #[test]
    fn invalid_guest_target_returns_error_instead_of_host_panic() {
        let seed = Seed64(33);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.push_event(SimTimeNs::from_ms(1), NodeId(999), None, EventKind::Tick);
        let err = c
            .step_once()
            .expect_err("out-of-bounds target must return DetError, not panic");
        assert!(err.to_string().contains("invalid event target"));
    }

    #[test]
    fn partition_matrix_isolates_and_heals_symmetrically() {
        let mut m = PartitionMatrix::all_open(3);
        assert!(m.is_open(NodeId(0), NodeId(1)));
        assert!(m.is_open(NodeId(1), NodeId(0)));

        m.set_isolated(NodeId(1), true);
        assert!(m.is_open(NodeId(1), NodeId(1))); // self-loop stays open
        assert!(!m.is_open(NodeId(0), NodeId(1)));
        assert!(!m.is_open(NodeId(1), NodeId(0)));
        assert!(!m.is_open(NodeId(2), NodeId(1)));
        assert!(m.is_open(NodeId(0), NodeId(2))); // unrelated link unaffected

        m.set_isolated(NodeId(1), false);
        assert!(m.is_open(NodeId(0), NodeId(1)));
        assert!(m.is_open(NodeId(1), NodeId(2)));
    }

    #[test]
    fn partitioned_node_blocks_delivery_until_healed() {
        let seed = Seed64(44);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        // Isolate node 1 before node 0's first tick at t=10ms.
        c.push_event(
            SimTimeNs::from_ms(1),
            NodeId(1),
            None,
            EventKind::PartitionNode { isolated: true },
        );
        c.run(8, false).unwrap();
        assert!(c.nodes[1].delivered.is_empty());

        // Heal node 1 and advance: subsequent messages must now arrive.
        c.push_event(
            c.now.saturating_add(1_000_000),
            NodeId(1),
            None,
            EventKind::PartitionNode { isolated: false },
        );
        c.run(15, false).unwrap();
        assert!(!c.nodes[1].delivered.is_empty());
    }

    #[test]
    fn stale_leader_split_brain_violation_halts_when_stop_on_violation_true() {
        let seed = Seed64(55);
        // Node 0 ticks at t=10ms and commits term=5; Node 1 ticks at t=11ms and commits stale term=3.
        let mut n0 = MockNode::new(NodeId(0), seed, 1);
        n0.commit_term = Some(5);
        let mut n1 = MockNode::new(NodeId(1), seed, 1);
        n1.commit_term = Some(3);

        let mut c = SimCluster::new(seed, vec![n0, n1], quiet_chaos(), 0).unwrap();
        let rep = c.run(50, true).unwrap();
        assert_eq!(rep.violations.len(), 1);
        assert_eq!(rep.violations[0].kind, "STALE_LEADER_SPLIT_BRAIN");
        assert!(rep.steps < 50, "must stop immediately on first violation");
    }

    #[test]
    fn snapshot_and_restore_reproduces_identical_future_merkle_root() {
        let seed = Seed64(77);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
                MockNode::new(NodeId(2), seed, 1),
            ],
            ChaosConfig::default(),
            0,
        )
        .unwrap();
        // Run 10 steps, take a snapshot, then run 30 more steps.
        for _ in 0..10 {
            c.step_once().unwrap();
        }
        let (sid, _) = c.snapshot(None).unwrap();
        let r1 = c.run(30, false).unwrap();

        // Restore to checkpoint and re-run 30 steps: cluster Merkle root & time must match bit-for-bit.
        c.restore(sid).unwrap();
        let r2 = c.run(30, false).unwrap();
        assert_eq!(r1.sim_time_ns, r2.sim_time_ns);
        assert_eq!(r1.cluster_merkle_root, r2.cluster_merkle_root);
        assert_eq!(r1.total_fuel, r2.total_fuel);
    }

    #[test]
    fn fault_tape_record_and_replay_match_exactly() {
        let seed = Seed64(88);
        let chaos = ChaosConfig {
            partition_prob_ppm: 400_000,
            crash_prob_ppm: 250_000,
            ..ChaosConfig::default()
        };
        let mut rec = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            chaos.clone(),
            0,
        )
        .unwrap();
        let r_rec = rec.run(60, false).unwrap();
        assert!(
            !r_rec.recorded_faults.is_empty(),
            "record run must capture stochastic faults"
        );

        let mut rep = SimCluster::with_fault_mode(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            chaos,
            0,
            FaultTapeMode::Replay(r_rec.recorded_faults.clone()),
        )
        .unwrap();
        let r_rep = rep.run(60, false).unwrap();
        assert_eq!(r_rec.sim_time_ns, r_rep.sim_time_ns);
        assert_eq!(r_rec.total_fuel, r_rep.total_fuel);
        assert_eq!(r_rec.cluster_merkle_root, r_rep.cluster_merkle_root);
        assert_eq!(r_rec.trace_hash, r_rep.trace_hash);
    }

    #[test]
    fn out_of_range_guest_outbox_destination_is_safely_ignored() {
        let seed = Seed64(99);
        let mut n0 = MockNode::new(NodeId(0), seed, 1);
        n0.dst_override = Some(NodeId(42));
        let mut c = SimCluster::new(
            seed,
            vec![n0, MockNode::new(NodeId(1), seed, 1)],
            quiet_chaos(),
            0,
        )
        .unwrap();
        let rep = c.run(10, false).unwrap();
        assert_eq!(rep.steps, 10);
        assert!(c.nodes[1].delivered.is_empty());
    }

    #[test]
    fn snapshot_rejects_non_quiescent_node_and_restore_rejects_unknown_id() {
        let seed = Seed64(101);
        let mut n0 = MockNode::new(NodeId(0), seed, 1);
        n0.quiescent = false;
        let mut c = SimCluster::new(seed, vec![n0], quiet_chaos(), 0).unwrap();
        assert!(c.snapshot(None).is_err());
        assert!(c.restore(SnapshotId(9999)).is_err());
    }

    #[test]
    fn pctcp_scheduler_is_deterministic_explores_distinct_orders_and_snapshots_cleanly() {
        let make = |seed: u64, scheduler: SchedulerMode| {
            let nodes = vec![
                MockNode::new(NodeId(0), Seed64(seed), 1),
                MockNode::new(NodeId(1), Seed64(seed), 1),
                MockNode::new(NodeId(2), Seed64(seed), 1),
            ];
            let chaos = ChaosConfig {
                scheduler,
                ..ChaosConfig::default()
            };
            SimCluster::new(Seed64(seed), nodes, chaos, 0).unwrap()
        };

        let sched = SchedulerMode::Pctcp {
            depth: 3,
            window_ms: 40,
        };
        let mut c1 = make(99, sched);
        let mut c2 = make(99, sched);
        let r1 = c1.run(120, false).unwrap();
        let r2 = c2.run(120, false).unwrap();
        assert_eq!(r1.trace_hash, r2.trace_hash);
        assert_eq!(r1.cluster_merkle_root, r2.cluster_merkle_root);
        assert_eq!(r1.hb_novelty, r2.hb_novelty);
        assert!(!r1.hb_novelty.is_empty());

        let mut c3 = make(99, sched);
        let _ = c3.run(40, false).unwrap();
        let (sid, _) = c3.snapshot(None).unwrap();
        let after_a = c3.run(40, false).unwrap();
        c3.restore(sid).unwrap();
        let after_b = c3.run(40, false).unwrap();
        assert_eq!(after_a.cluster_merkle_root, after_b.cluster_merkle_root);
        assert_eq!(after_a.trace_hash, after_b.trace_hash);
    }

    #[test]
    fn guest_property_outbox_records_always_sometimes_and_unreachable() {
        let mut c = SimCluster::new(
            Seed64(7),
            vec![
                MockNode::new(NodeId(0), Seed64(7), 1),
                MockNode::new(NodeId(1), Seed64(7), 1),
            ],
            ChaosConfig::default(),
            0,
        )
        .unwrap();
        let outbox = HostOutbox {
            sent_msgs: Vec::new(),
            commits: Vec::new(),
            always_violations: vec!["inv_a".to_string()],
            sometimes_hits: vec!["saw_recovery".to_string()],
            unreachable_hits: vec!["impossible_branch".to_string()],
            guidance_hits: vec![GuidanceHit::Numeric {
                id: "margin".into(),
                maximize: true,
                left: 8,
                right: 10,
            }],
            cov_edges: Vec::new(),
            cmp_distances: BTreeMap::new(),
        };
        c.drain_outbox(NodeId(0), SeqId(1), outbox);
        assert_eq!(c.sometimes.counts.get("saw_recovery"), Some(&1));
        assert_eq!(c.violations.len(), 2);
        assert_eq!(c.violations[0].kind, "ALWAYS_VIOLATION:inv_a");
        assert_eq!(c.violations[1].kind, "UNREACHABLE_HIT:impossible_branch");
    }
    #[test]
    fn swarm_profile_samples_diverse_deterministic_regimes() {
        let base = ChaosConfig::default();
        let mut regimes = BTreeSet::new();
        for seed in 1..=30 {
            let p1 = SwarmProfile::sample(Seed64(seed), &base);
            let p2 = SwarmProfile::sample(Seed64(seed), &base);
            assert_eq!(p1, p2);
            let applied = p1.apply(&base);
            assert!(applied.drop_prob_ppm <= 900_000);
            regimes.insert(p1.regime);
        }
        assert!(
            regimes.len() >= 4,
            "expected diverse swarm regimes, got {regimes:?}"
        );
    }

    #[test]
    fn guidance_summary_tracks_monotonic_extrema_and_merges() {
        let mut g1 = GuidanceSummary::default();
        assert!(g1.record(
            &GuidanceHit::Numeric {
                id: "queue".into(),
                maximize: true,
                left: 5,
                right: 10,
            },
            10,
            SimTimeNs::from_ms(10),
        ));
        assert!(!g1.record(
            &GuidanceHit::Numeric {
                id: "queue".into(),
                maximize: true,
                left: 3,
                right: 10,
            },
            11,
            SimTimeNs::from_ms(11),
        ));
        assert!(g1.record(
            &GuidanceHit::Numeric {
                id: "queue".into(),
                maximize: true,
                left: 9,
                right: 10,
            },
            15,
            SimTimeNs::from_ms(15),
        ));
        assert_eq!(g1.best_by_id["queue"].score, -1);
        assert_eq!(g1.best_by_id["queue"].step, 15);

        let mut g2 = GuidanceSummary::default();
        g2.record(
            &GuidanceHit::Bool {
                id: "all_ok".into(),
                true_count: 2,
                total_count: 4,
            },
            20,
            SimTimeNs::from_ms(20),
        );
        g1.merge(&g2);
        assert_eq!(g1.best_by_id["all_ok"].score, 500_000);
    }

    #[test]
    fn urw_scheduler_is_deterministic_and_samples_asymmetric_interleavings() {
        let mut s1 = UrwState::new(Seed64(1337), 3, 50);
        let mut s2 = UrwState::new(Seed64(1337), 3, 50);
        let mk = |node: u32, seq: u64| ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(seq),
            target: NodeId(node),
            target_incarnation: None,
            kind: EventKind::Tick,
        };
        let cands = vec![mk(0, 1), mk(1, 2), mk(2, 3)];
        let mut counts = [0usize; 3];
        for _ in 0..90 {
            let p1 = s1.pick_index(&cands, &[]);
            let p2 = s2.pick_index(&cands, &[]);
            assert_eq!(p1, p2, "URW scheduler must be bit-for-bit deterministic");
            counts[p1] += 1;
            s1.on_step(NodeId(p1 as u32));
            s2.on_step(NodeId(p2 as u32));
        }
        assert!(
            counts.iter().all(|&c| c > 0),
            "URW must sample all runnable nodes: {counts:?}"
        );
    }

    #[test]
    fn restore_preserves_chaos_fault_mode_and_isolates_sibling_traces() {
        let seed = Seed64(101);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut cluster = SimCluster::new(seed, nodes, ChaosConfig::default(), 0).unwrap();
        cluster.enable_trace_recording(true);
        cluster.run(5, false).unwrap();
        let (snap_a, _) = cluster.snapshot(None).unwrap();
        let trace_a = cluster.trace_entries.clone();

        // Branch 1: mutate chaos + fault_mode + trace entries
        let branch_chaos = ChaosConfig {
            drop_prob_ppm: 900_000,
            ..Default::default()
        };
        cluster.fork_branch(Seed64(202), branch_chaos);
        cluster.run(5, false).unwrap();
        let (snap_b, _) = cluster.snapshot(Some(snap_a)).unwrap();
        let trace_b = cluster.trace_entries.clone();
        assert!(trace_b.len() > trace_a.len());

        // Restore back to snap_a and run Branch 2 (different actions)
        cluster.restore(snap_a).unwrap();
        assert_eq!(cluster.seed, seed);
        assert_eq!(
            cluster.chaos.drop_prob_ppm,
            ChaosConfig::default().drop_prob_ppm
        );
        assert_eq!(cluster.trace_entries.len(), trace_a.len());
        cluster.isolate_node_now(NodeId(0));
        cluster.run(5, false).unwrap();

        // Restore back to snap_b: must NOT contain Branch 2's trace entries!
        cluster.restore(snap_b).unwrap();
        assert_eq!(cluster.seed, Seed64(202));
        assert_eq!(cluster.chaos.drop_prob_ppm, 900_000);
        assert_eq!(cluster.trace_entries.len(), trace_b.len());
        assert_eq!(
            cluster.trace_entries[trace_a.len()].event_kind,
            trace_b[trace_a.len()].event_kind
        );
    }

    #[test]
    fn same_term_conflicting_commit_triggers_split_brain_violation() {
        let seed = Seed64(303);
        let mut n0 = MockNode::new(NodeId(0), seed, 1);
        n0.commit_term = Some(3);
        let mut n1 = MockNode::new(NodeId(1), seed, 2);
        n1.commit_term = Some(3);
        let mut cluster = SimCluster::new(seed, vec![n0, n1], ChaosConfig::default(), 0).unwrap();
        cluster.push_event(
            SimTimeNs::from_ms(1),
            NodeId(0),
            None,
            EventKind::ClientWrite { key: 7, val: 111 },
        );
        cluster.push_event(
            SimTimeNs::from_ms(2),
            NodeId(1),
            None,
            EventKind::ClientWrite { key: 7, val: 222 },
        );
        cluster.run(10, false).unwrap();
        assert!(
            cluster
                .violations
                .iter()
                .any(|v| v.kind == "SAME_TERM_SPLIT_BRAIN"),
            "expected SAME_TERM_SPLIT_BRAIN violation, got {:?}",
            cluster.violations
        );
    }

    #[test]
    fn replay_anchored_injects_due_faults_before_later_events() {
        let seed = Seed64(404);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let tape = vec![
            ScheduledFault {
                trigger_step: 99,
                deliver_at: SimTimeNs::from_ms(15),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(5),
                target: NodeId(1),
                op: FaultOp::PartitionNode { isolated: true },
            },
        ];
        let mut cluster = SimCluster::with_fault_mode(
            seed,
            nodes,
            ChaosConfig::default(),
            0,
            FaultTapeMode::ReplayAnchored(tape),
        )
        .unwrap();
        cluster.step_once().unwrap();
        // Node 1's anchored fault at t=5ms must fire BEFORE initial ticks at t=10ms.
        assert_eq!(cluster.now, SimTimeNs::from_ms(5));
        assert!(!cluster.matrix.is_open(NodeId(1), NodeId(0)));
    }

    #[test]
    fn pctcp_fork_branch_offsets_change_points_and_urw_groups_by_runnable_node() {
        let seed = Seed64(505);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut cluster = SimCluster::new(seed, nodes, ChaosConfig::default(), 0).unwrap();
        cluster.run(25, false).unwrap();
        let chaos = ChaosConfig {
            scheduler: SchedulerMode::Pctcp {
                depth: 3,
                window_ms: 40,
            },
            ..Default::default()
        };
        cluster.fork_branch(Seed64(606), chaos);
        assert!(cluster.pctcp.change_points.iter().all(|&cp| cp > 25));

        let mut urw = UrwState::new(Seed64(707), 2, 100);
        let cands = vec![
            ScheduledEvent {
                deliver_at: SimTimeNs::from_ms(1),
                seq_id: SeqId(1),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
            ScheduledEvent {
                deliver_at: SimTimeNs::from_ms(2),
                seq_id: SeqId(2),
                target: NodeId(1),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
        ];
        // Node 0 is crashed -> URW must pick runnable Node 1 (index 1).
        let picked = urw.pick_index(&cands, &[NodeLifecycle::Crashed, NodeLifecycle::Running]);
        assert_eq!(picked, 1);
    }
}
