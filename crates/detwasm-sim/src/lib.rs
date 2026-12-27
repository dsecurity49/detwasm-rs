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

/// Fault injection types, swarm chaos profiles, and network partition matrices.
pub mod faults;
/// Discrete-event queue entries, node lifecycle states, and deterministic schedulers.
pub mod scheduler;
/// Low-level timing wheel, sparse set, survival ladder, memory parachute, affine clocks, and frame arena.
pub mod survival;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use detwasm_snap::{NodeSnapshot, SnapshotStore};
use detwasm_types::{
    CrashReason, DetError, DetRng, DetRngState, FuelBudget, IncarnationId, NodeId, PageHash,
    PrfCoord, RngVersion, Seed64, SeqId, SimTimeNs, SnapshotId, StepOutcome, TraceEntry,
    TraceEntryV2, WasmTrapFrame, node_sentinel, trace_flags, trace_kind,
};
use serde::{Deserialize, Serialize};

pub use faults::{
    ChaosConfig, FaultOp, FaultTapeMode, PartitionMatrix, ScheduledFault, SwarmProfile,
};
use scheduler::SchedulerState;
pub use scheduler::{EventKind, NodeLifecycle, ScheduledEvent, SchedulerMode, events_conflict};
pub use survival::{
    DEFAULT_MAX_ARENA_BYTES, DEFAULT_PARACHUTE_RESERVE_BYTES, EmergencyReproInput,
    MAX_NET_FRAME_BYTES, MAX_SPARSE_UNIVERSE, MemoryParachute, MemoryParachuteState, NetFrameArena,
    NetFrameRef, NodeClockConfig, NodeClockState, PARACHUTE_FORMAT_BUF_BYTES, RadixTimingWheel,
    SparseSetU32, SurvivalLadder, SurvivalTier, WorkerScratch,
};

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
    /// Captured WebAssembly guest backtrace frames at the violation/trap site, if available.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wasm_backtrace: Vec<WasmTrapFrame>,
}

/// Policy governing how [`SimCluster`] handles guest Wasm traps and fuel exhaustion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TrapPolicy {
    /// Silently ignore guest traps and fuel exhaustion after accounting consumed fuel.
    Ignore,
    /// Record an [`InvariantViolation`] (`GUEST_TRAP` or `FUEL_EXHAUSTED`) immediately (default).
    #[default]
    RecordViolation,
    /// Treat guest traps and fuel exhaustion as a node crash that reboots after `restart_delay_ms`.
    CrashNode {
        /// Reboot delay in virtual milliseconds.
        restart_delay_ms: u64,
    },
}

fn default_guidance_maximize_true() -> bool {
    true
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
    /// Boolean conjunction/disjunction guidance (`true_count` out of `total_count`).
    Bool {
        /// Assertion identifier.
        id: String,
        /// Number of sub-conditions that evaluated to `true` (never inverted).
        true_count: u32,
        /// Total sub-conditions evaluated.
        total_count: u32,
        /// Guidance direction: `true` rewards more satisfied (`true`) clauses (`sometimes_all!`),
        /// `false` rewards more unsatisfied (`false`) clauses toward violation (`always_some!`).
        #[serde(default = "default_guidance_maximize_true")]
        maximize_true: bool,
    },
}

impl GuidanceHit {
    /// Constructs a monotonic numeric guidance observation from unsigned 64-bit operands.
    pub fn numeric_u64(id: impl Into<String>, maximize: bool, left: u64, right: u64) -> Self {
        Self::Numeric {
            id: id.into(),
            maximize,
            left: detwasm_types::u64_to_ordered_i64(left),
            right: detwasm_types::u64_to_ordered_i64(right),
        }
    }

    /// Constructs a monotonic numeric guidance observation from `f64` operands (`None` on `NaN`).
    pub fn numeric_f64(
        id: impl Into<String>,
        maximize: bool,
        left: f64,
        right: f64,
    ) -> Option<Self> {
        Some(Self::Numeric {
            id: id.into(),
            maximize,
            left: detwasm_types::f64_to_ordered_i64(left)?,
            right: detwasm_types::f64_to_ordered_i64(right)?,
        })
    }

    /// Constructs a monotonic numeric guidance observation from `f32` operands (`None` on `NaN`).
    pub fn numeric_f32(
        id: impl Into<String>,
        maximize: bool,
        left: f32,
        right: f32,
    ) -> Option<Self> {
        Some(Self::Numeric {
            id: id.into(),
            maximize,
            left: detwasm_types::f32_to_ordered_i64(left)?,
            right: detwasm_types::f32_to_ordered_i64(right)?,
        })
    }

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
                maximize_true,
                ..
            } => {
                if total_count == 0 {
                    0
                } else {
                    let clamped_true = true_count.min(total_count);
                    let progress = if maximize_true {
                        clamped_true
                    } else {
                        total_count - clamped_true
                    };
                    (i128::from(progress) * 1_000_000) / i128::from(total_count)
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

/// Antithesis-style 5-state classification for a single guest assertion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssertionStatus {
    /// `always!` evaluated at least once and never failed.
    AlwaysPassed,
    /// `always!` evaluated to `false` at least once.
    AlwaysFailed,
    /// `sometimes!` evaluated to `true` at least once.
    SometimesReached,
    /// `sometimes!` was declared/required or evaluated `false`, but never `true`.
    SometimesUnreached,
    /// `unreachable!` was reached at least once.
    UnreachableHit,
}

impl AssertionStatus {
    /// Returns a compact canonical label for CLI and HTML scorecards.
    pub fn label(self) -> &'static str {
        match self {
            Self::AlwaysPassed => "ALWAYS_PASSED",
            Self::AlwaysFailed => "ALWAYS_FAILED",
            Self::SometimesReached => "SOMETIMES_REACHED",
            Self::SometimesUnreached => "SOMETIMES_UNREACHED",
            Self::UnreachableHit => "UNREACHABLE_HIT",
        }
    }

    /// Monotonic lattice rank: `UnreachableHit > AlwaysFailed > AlwaysPassed > SometimesReached > SometimesUnreached`.
    fn rank(self) -> u8 {
        match self {
            Self::SometimesUnreached => 0,
            Self::SometimesReached => 1,
            Self::AlwaysPassed => 2,
            Self::AlwaysFailed => 3,
            Self::UnreachableHit => 4,
        }
    }

    /// Monotonic join: never downgrades a higher-severity status on ID reuse or merge.
    fn join(self, other: Self) -> Self {
        if other.rank() > self.rank() {
            other
        } else {
            self
        }
    }
}

/// Per-assertion telemetry row inside an [`AssertionMatrix`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionEntry {
    /// Assertion identifier.
    pub id: String,
    /// 5-state Antithesis classification.
    pub status: AssertionStatus,
    /// Total times the assertion evaluated `true`.
    pub pass_count: u64,
    /// Total times the assertion evaluated `false` (or was hit for `unreachable!`).
    pub fail_count: u64,
}

/// Complete 5-state Antithesis assertion matrix aggregated across a run or swarm.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssertionMatrix {
    /// Deterministic map from assertion ID to its [`AssertionEntry`].
    pub entries: BTreeMap<String, AssertionEntry>,
}

impl AssertionMatrix {
    /// Returns `true` when no assertions have been recorded.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records a single `always!(id, cond)` evaluation.
    pub fn record_always(&mut self, id: &str, cond: bool) {
        let next = if cond {
            AssertionStatus::AlwaysPassed
        } else {
            AssertionStatus::AlwaysFailed
        };
        let entry = self
            .entries
            .entry(id.to_string())
            .or_insert_with(|| AssertionEntry {
                id: id.to_string(),
                status: next,
                pass_count: 0,
                fail_count: 0,
            });
        if cond {
            entry.pass_count = entry.pass_count.saturating_add(1);
        } else {
            entry.fail_count = entry.fail_count.saturating_add(1);
        }
        entry.status = entry.status.join(next);
    }

    /// Records a single `sometimes!(id, cond)` evaluation.
    pub fn record_sometimes(&mut self, id: &str, cond: bool) {
        let next = if cond {
            AssertionStatus::SometimesReached
        } else {
            AssertionStatus::SometimesUnreached
        };
        let entry = self
            .entries
            .entry(id.to_string())
            .or_insert_with(|| AssertionEntry {
                id: id.to_string(),
                status: next,
                pass_count: 0,
                fail_count: 0,
            });
        if cond {
            entry.pass_count = entry.pass_count.saturating_add(1);
        } else {
            entry.fail_count = entry.fail_count.saturating_add(1);
        }
        entry.status = entry.status.join(next);
    }

    /// Records a hit on an `unreachable!(id)` assertion.
    pub fn record_unreachable(&mut self, id: &str) {
        let entry = self
            .entries
            .entry(id.to_string())
            .or_insert_with(|| AssertionEntry {
                id: id.to_string(),
                status: AssertionStatus::UnreachableHit,
                pass_count: 0,
                fail_count: 0,
            });
        entry.fail_count = entry.fail_count.saturating_add(1);
        entry.status = entry.status.join(AssertionStatus::UnreachableHit);
    }

    /// Ensures every required `sometimes!` property is present, marking unseen ones as [`AssertionStatus::SometimesUnreached`].
    pub fn require_sometimes(&mut self, required: &[&str]) {
        for &id in required {
            self.entries
                .entry(id.to_string())
                .or_insert_with(|| AssertionEntry {
                    id: id.to_string(),
                    status: AssertionStatus::SometimesUnreached,
                    pass_count: 0,
                    fail_count: 0,
                });
        }
    }

    /// Merges another [`AssertionMatrix`] into `self` monotonically across swarm runs.
    pub fn merge(&mut self, other: &AssertionMatrix) {
        for (id, o) in &other.entries {
            match self.entries.get_mut(id) {
                None => {
                    self.entries.insert(id.clone(), o.clone());
                }
                Some(cur) => {
                    cur.pass_count = cur.pass_count.saturating_add(o.pass_count);
                    cur.fail_count = cur.fail_count.saturating_add(o.fail_count);
                    cur.status = cur.status.join(o.status);
                }
            }
        }
    }

    /// Returns counts `(always_passed, always_failed, sometimes_reached, sometimes_unreached, unreachable_hit)`.
    pub fn counts_by_status(&self) -> (usize, usize, usize, usize, usize) {
        let mut ap = 0;
        let mut af = 0;
        let mut sr = 0;
        let mut su = 0;
        let mut uh = 0;
        for e in self.entries.values() {
            match e.status {
                AssertionStatus::AlwaysPassed => ap += 1,
                AssertionStatus::AlwaysFailed => af += 1,
                AssertionStatus::SometimesReached => sr += 1,
                AssertionStatus::SometimesUnreached => su += 1,
                AssertionStatus::UnreachableHit => uh += 1,
            }
        }
        (ap, af, sr, su, uh)
    }

    /// Formats a concise one-line CLI summary of the 5-state assertion matrix.
    pub fn format_summary_line(&self) -> String {
        let (ap, af, sr, su, uh) = self.counts_by_status();
        format!(
            "always_passed={ap} always_failed={af} sometimes_reached={sr} sometimes_unreached={su} unreachable_hit={uh}"
        )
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

/// Buffered outbound messages and commits emitted by a single [`SimNode`] callback.
#[derive(Debug, Default, Clone)]
pub struct HostOutbox {
    /// Outbound wire messages to route through the simulated network.
    pub sent_msgs: Vec<NetMessage>,
    /// Protocol commits logged as `(term, key, val)`.
    pub commits: Vec<(i32, i32, i32)>,
    /// Guest `always!(id, true)` property passes reported during the step.
    pub always_passes: Vec<String>,
    /// Guest `always!(id, false)` property failures reported during the step.
    pub always_violations: Vec<String>,
    /// Guest `sometimes!(id, true)` reachability hits reported during the step.
    pub sometimes_hits: Vec<String>,
    /// Guest `sometimes!(id, false)` non-hits reported during the step.
    pub sometimes_misses: Vec<String>,
    /// Guest `unreachable!(id)` hits reported during the step.
    pub unreachable_hits: Vec<String>,
    /// Guest numeric/boolean guidance observations emitted during the step.
    pub guidance_hits: Vec<GuidanceHit>,
    /// Load-time instrumented Wasm bytecode AFL++ edge-pair hashes hit during the step.
    pub cov_edges: Vec<u32>,
    /// Minimum CmpLog operand distance `|lhs - rhs|` observed per Wasm comparison site.
    pub cmp_distances: BTreeMap<u32, u64>,
    /// Captured WebAssembly guest backtrace frames from a trap or assertion failure in this step.
    pub trap_frames: Vec<WasmTrapFrame>,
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

    /// Updates the node's wall-clock `CLOCK_REALTIME` (which may jump backward under NTP step
    /// injection) immediately before executing a guest callback.
    fn set_node_realtime_ns(&mut self, _realtime_ns: i128) {}
}

fn default_seed64() -> Seed64 {
    Seed64(0)
}

fn default_next_trace_seq() -> u64 {
    1
}

fn default_snapshot_rng_version() -> RngVersion {
    RngVersion::V1LegacyModulo
}

#[derive(Debug, Clone)]
struct TraceChunk {
    parent: Option<Arc<TraceChunk>>,
    entries: Vec<TraceEntry>,
    entries_v2: Vec<TraceEntryV2>,
}

impl TraceChunk {
    fn is_ancestor_or_eq(
        ancestor: Option<&Arc<TraceChunk>>,
        mut cur: Option<&Arc<TraceChunk>>,
    ) -> bool {
        match ancestor {
            None => true,
            Some(anc) => {
                while let Some(node) = cur {
                    if Arc::ptr_eq(node, anc) {
                        return true;
                    }
                    cur = node.parent.as_ref();
                }
                false
            }
        }
    }

    fn materialize(tip: Option<&Arc<TraceChunk>>) -> (Vec<TraceEntry>, Vec<TraceEntryV2>) {
        let mut chain = Vec::new();
        let mut cur = tip;
        while let Some(node) = cur {
            chain.push(node);
            cur = node.parent.as_ref();
        }
        chain.reverse();
        let total_v1: usize = chain.iter().map(|c| c.entries.len()).sum();
        let total_v2: usize = chain.iter().map(|c| c.entries_v2.len()).sum();
        let mut v1 = Vec::with_capacity(total_v1);
        let mut v2 = Vec::with_capacity(total_v2);
        for c in chain {
            v1.extend_from_slice(&c.entries);
            v2.extend_from_slice(&c.entries_v2);
        }
        (v1, v2)
    }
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
    /// 5-state Antithesis assertion matrix accumulated so far.
    #[serde(default)]
    pub assertions: AssertionMatrix,
    /// Monotonic guidance extrema accumulated so far.
    #[serde(default)]
    pub guidance: GuidanceSummary,
    /// Distinct Wasm bytecode branch-edge IDs reached so far.
    #[serde(default)]
    pub cov_edges: BTreeSet<u32>,
    violations: Vec<InvariantViolation>,
    trace_entries_len: usize,
    #[serde(default)]
    trace_entries_v2_len: usize,
    last_merkle_root: [u8; 32],
    #[serde(default)]
    scheduler: SchedulerState,
    #[serde(default)]
    use_orthogonal_prf: bool,
    #[serde(default)]
    edge_send_counts: BTreeMap<(u32, u32), u64>,
    #[serde(default)]
    node_clocks: Vec<NodeClockState>,
    #[serde(default)]
    last_node_seq: Vec<u64>,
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
    #[serde(default)]
    trap_policy: TrapPolicy,
    #[serde(skip)]
    trace_chunk: Option<Arc<TraceChunk>>,
    #[allow(dead_code)]
    #[serde(default)]
    net_frames_len: usize,
    #[serde(default)]
    parachute_deployed: bool,
    #[serde(default)]
    parachute_state: Option<MemoryParachuteState>,
    #[serde(default = "default_next_trace_seq")]
    next_trace_seq: u64,
    #[serde(default)]
    msg_send_trace_seq: BTreeMap<u64, u64>,
    #[serde(default)]
    msg_frame_refs: BTreeMap<u64, NetFrameRef>,
    #[serde(default = "default_snapshot_rng_version")]
    rng_version: RngVersion,
    #[serde(default)]
    node_fuel_budgets: Vec<FuelBudget>,
    #[serde(default)]
    survival_ladder: SurvivalLadder,
    #[serde(default)]
    pending_replay_fault_ids: BTreeMap<u64, usize>,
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
    /// Complete 5-state Antithesis assertion matrix observed during the run.
    pub assertions: AssertionMatrix,
    /// Monotonic numeric/boolean guidance extrema observed during the run.
    pub guidance: GuidanceSummary,
    /// Binary trace entries (populated when `enable_trace_recording(true)` was set).
    pub trace_entries: Vec<TraceEntry>,
    /// 64-byte causal trace entries (populated when `enable_trace_recording(true)` was set).
    pub trace_entries_v2: Vec<TraceEntryV2>,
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
    /// Varghese-Lauck 11-level 64-way XOR-prefix radix timing wheel of pending [`ScheduledEvent`]s.
    pub queue: RadixTimingWheel,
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
    /// Captured 64-byte cache-line-aligned [`TraceEntryV2`] records with `parent_seq_id` causality.
    pub trace_entries_v2: Vec<TraceEntryV2>,
    /// Maps recorded fault `trace_seq_id` -> exact index in the active replay fault tape (for collision-free causal-cone slicing).
    pub replayed_fault_seqs: BTreeMap<u64, usize>,
    /// Pending event `seq_id` -> replay fault tape index (preserved across snapshot/restore).
    pending_replay_fault_ids: BTreeMap<u64, usize>,
    /// Whether to buffer full [`TraceEntry`] and [`TraceEntryV2`] records in memory.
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
    /// 5-state Antithesis assertion matrix accumulated during this run.
    pub assertions: AssertionMatrix,
    /// Monotonic numeric/boolean guidance extrema observed during this run.
    pub guidance: GuidanceSummary,
    /// Distinct Wasm bytecode branch-edge IDs reached during this run (Briggs-Torczon $O(1)$-clear sparse set).
    pub cov_edges: SparseSetU32,
    /// Reference-counted CoW snapshot store for time-travel restore and shrinking.
    pub snapshots: SnapshotStore<SimStateSnapshot>,
    scheduler: SchedulerState,
    last_trace_chunk: Option<Arc<TraceChunk>>,
    last_chunk_entries_len: usize,
    last_chunk_entries_v2_len: usize,
    last_chunk_last_seq: Option<u64>,
    last_chunk_v2_last_seq: Option<u64>,
    last_step_v2_idx: Option<(SeqId, usize)>,
    /// When `true`, network drops and latencies use stateless [`detwasm_types::OrthogonalPrf`] draws keyed by `(src, dst, edge_seq)`.
    pub use_orthogonal_prf: bool,
    edge_send_counts: BTreeMap<(u32, u32), u64>,
    /// Exact `i128` affine per-node clock models.
    pub node_clocks: Vec<NodeClockState>,
    last_node_seq: Vec<u64>,
    /// Apollo 11 AGC `1202` 4-tier memory survival ladder.
    pub survival_ladder: SurvivalLadder,
    /// Optional pre-allocated Dave Plummer / SQLite emergency parachute for `Tier3Red` flush.
    memory_parachute: Option<MemoryParachute>,
    /// Optional external async-signal-safe stop flag checked by [`SurvivalLadder`].
    emergency_stop_flag: Option<Arc<AtomicBool>>,
    /// Whether `Tier3Red` deployed the parachute and halted execution cleanly.
    parachute_deployed: bool,
    /// Contiguous arena storing variable-length binary frames (up to 64 KiB each).
    pub net_frames: NetFrameArena,
    /// Reusable Jeff Bonwick-style per-worker scratch arena (`candidates`, `cov_edges`, `scratch_u32`).
    scratch: WorkerScratch,
    /// Strictly monotonic unique trace sequence ID (`>= 1`) preventing `parent_seq_id == seq_id` self-loops.
    next_trace_seq: u64,
    /// Maps pending `DeliverMsg` event `seq_id` to the sender's `TraceEntryV2` sequence ID for cross-node causality.
    msg_send_trace_seq: BTreeMap<u64, u64>,
    /// Maps pending `DeliverMsg` event `seq_id` to its wire payload frame stored in [`Self::net_frames`].
    msg_frame_refs: BTreeMap<u64, NetFrameRef>,
    /// Per-node active step [`FuelBudget`] tracking.
    node_fuel_budgets: Vec<FuelBudget>,
    /// Active PRNG range-sampling version (`V1LegacyModulo` vs `V2LemireUnbiased`).
    pub rng_version: RngVersion,
    /// Unique happens-before causality pairs observed during this run.
    pub hb_novelty: BTreeSet<(u16, u16, u16, u16)>,
    last_node_event: BTreeMap<u16, (u16, u16)>,
    last_global_event: Option<(u16, u16)>,
    trace_hashers: BTreeMap<SnapshotId, blake3::Hasher>,
    /// Policy governing guest Wasm traps and fuel exhaustion.
    pub trap_policy: TrapPolicy,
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

    /// Initializes a cluster with an explicit [`FaultTapeMode`] using [`RngVersion::V2LemireUnbiased`].
    pub fn with_fault_mode(
        seed: Seed64,
        nodes: Vec<N>,
        chaos: ChaosConfig,
        bug_mode: i32,
        fault_mode: FaultTapeMode,
    ) -> Result<Self, DetError> {
        Self::with_fault_mode_and_rng_version(
            seed,
            nodes,
            chaos,
            bug_mode,
            fault_mode,
            RngVersion::V2LemireUnbiased,
        )
    }

    /// Initializes a cluster with an explicit [`FaultTapeMode`] and [`RngVersion`].
    pub fn with_fault_mode_and_rng_version(
        seed: Seed64,
        nodes: Vec<N>,
        chaos: ChaosConfig,
        bug_mode: i32,
        fault_mode: FaultTapeMode,
        rng_version: RngVersion,
    ) -> Result<Self, DetError> {
        if nodes.len() > node_sentinel::FIRST_RESERVED as usize {
            return Err(DetError::Simulation(format!(
                "cluster size {} exceeds maximum non-reserved node count {}",
                nodes.len(),
                node_sentinel::FIRST_RESERVED
            )));
        }
        for n in &nodes {
            if node_sentinel::is_reserved(n.node_id().0) {
                return Err(DetError::Simulation(format!(
                    "node ID {} collides with reserved sentinel range >= {}",
                    n.node_id().0,
                    node_sentinel::FIRST_RESERVED
                )));
            }
        }
        let mut fault_mode = fault_mode;
        fault_mode.normalize();
        let num_nodes = nodes.len() as u32;
        let scheduler = SchedulerState::for_mode(chaos.scheduler, seed, num_nodes as usize, 0);
        let initial_fuel_budget = FuelBudget::new(chaos.fuel_per_step);
        let mut cluster = Self {
            seed,
            chaos,
            now: SimTimeNs::ZERO,
            steps_executed: 0,
            next_seq: 0,
            net_rng: seed.derive_net_rng_versioned(rng_version),
            fault_rng: seed.derive_fault_rng_versioned(rng_version),
            matrix: PartitionMatrix::all_open(num_nodes),
            nodes,
            lifecycle: vec![NodeLifecycle::Running; num_nodes as usize],
            queue: RadixTimingWheel::new(),
            commits: Vec::new(),
            highest_committed_term_by_key: BTreeMap::new(),
            violations: Vec::new(),
            next_client_val: 100,
            total_fuel: 0,
            trace_hasher: blake3::Hasher::new(),
            trace_entries: Vec::new(),
            trace_entries_v2: Vec::new(),
            replayed_fault_seqs: BTreeMap::new(),
            pending_replay_fault_ids: BTreeMap::new(),
            record_trace_entries: false,
            last_merkle_root: [0u8; 32],
            fault_mode,
            recorded_faults: Vec::new(),
            replay_cursor: 0,
            sometimes: SometimesSummary::default(),
            assertions: AssertionMatrix::default(),
            guidance: GuidanceSummary::default(),
            cov_edges: SparseSetU32::with_universe(4096),
            snapshots: SnapshotStore::new(),
            scheduler,
            last_trace_chunk: None,
            last_chunk_entries_len: 0,
            last_chunk_entries_v2_len: 0,
            last_chunk_last_seq: None,
            last_chunk_v2_last_seq: None,
            last_step_v2_idx: None,
            use_orthogonal_prf: false,
            edge_send_counts: BTreeMap::new(),
            node_clocks: vec![NodeClockState::default(); num_nodes as usize],
            last_node_seq: vec![0; num_nodes as usize],
            survival_ladder: SurvivalLadder::default(),
            memory_parachute: None,
            emergency_stop_flag: None,
            parachute_deployed: false,
            net_frames: NetFrameArena::with_capacity(4096),
            scratch: WorkerScratch::new(4096),
            next_trace_seq: 1,
            msg_send_trace_seq: BTreeMap::new(),
            msg_frame_refs: BTreeMap::new(),
            node_fuel_budgets: vec![initial_fuel_budget; num_nodes as usize],
            rng_version,
            hb_novelty: BTreeSet::new(),
            last_node_event: BTreeMap::new(),
            last_global_event: None,
            trace_hashers: BTreeMap::new(),
            trap_policy: TrapPolicy::default(),
        };

        for idx in 0..cluster.nodes.len() {
            let id = NodeId(idx as u32);
            let init_out = cluster.nodes[idx].call_init(num_nodes, bug_mode)?;
            cluster.account_fuel(SeqId(0), id, &init_out, &[]);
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

    /// Configures how [`SimCluster`] responds to guest Wasm traps and fuel exhaustion.
    pub fn set_trap_policy(&mut self, policy: TrapPolicy) {
        self.trap_policy = policy;
    }

    /// Enables or disables stateless [`detwasm_types::OrthogonalPrf`] draws for per-link packet drops and delays.
    pub fn set_orthogonal_prf(&mut self, enabled: bool) {
        self.use_orthogonal_prf = enabled;
    }

    /// Configures an exact `i128` affine clock model (`offset_ns`, `drift_ppm`, `realtime_jump_ns`)
    /// for `node`.
    pub fn set_node_clock(&mut self, node: NodeId, config: NodeClockConfig) {
        if let Some(clk) = self.node_clocks.get_mut(node.0 as usize) {
            clk.config = config;
        }
    }

    /// Reads `node`'s strictly monotonic clock at current cluster time (`self.now`).
    pub fn node_monotonic_ns(&mut self, node: NodeId) -> u64 {
        if let Some(clk) = self.node_clocks.get_mut(node.0 as usize) {
            clk.read_monotonic_ns(self.now)
        } else {
            self.now.0
        }
    }

    /// Reads `node`'s wall-clock `REALTIME` (may jump backward under NTP step injection).
    pub fn node_realtime_ns(&self, node: NodeId) -> i128 {
        if let Some(clk) = self.node_clocks.get(node.0 as usize) {
            clk.read_realtime_ns(self.now)
        } else {
            i128::from(self.now.0)
        }
    }

    /// Configures a memory budget in bytes for both [`Self::snapshots`] (`BudgetDAG-GC`) and
    /// [`Self::survival_ladder`] (Apollo `1202` 4-tier survival).
    pub fn set_memory_budget_bytes(&mut self, budget: Option<usize>) {
        self.snapshots.set_memory_budget_bytes(budget);
        self.prune_trace_hashers();
        self.survival_ladder.set_budget_bytes(budget);
    }

    /// Arms or clears the Dave Plummer / SQLite pre-allocated [`MemoryParachute`] used on `Tier3Red`.
    pub fn set_memory_parachute(&mut self, parachute: Option<MemoryParachute>) {
        self.memory_parachute = parachute;
    }

    /// Attaches an async-signal-safe emergency stop flag checked by [`Self::survival_ladder`].
    pub fn set_emergency_stop_flag(&mut self, flag: Option<Arc<AtomicBool>>) {
        self.emergency_stop_flag = flag;
    }

    /// Returns `true` if `Tier3Red` triggered the emergency parachute and halted the simulation.
    pub fn is_parachute_deployed(&self) -> bool {
        self.parachute_deployed
    }

    /// Returns the emergency `.detrepro` JSON flushed by the parachute (if deployed),
    /// borrowing directly from the parachute's pre-allocated formatting buffer with zero allocation.
    pub fn last_emergency_repro_json(&self) -> Option<&str> {
        self.memory_parachute
            .as_ref()
            .and_then(MemoryParachute::last_flushed_json)
    }

    /// Returns the most recent step [`FuelBudget`] tracked for `node`.
    pub fn node_fuel_budget(&self, node: NodeId) -> Option<FuelBudget> {
        self.node_fuel_budgets.get(node.0 as usize).copied()
    }

    /// Exports the learned Q-table from the [`SchedulerMode::Ql`] scheduler for persistence across runs.
    pub fn export_ql_table(&self) -> BTreeMap<(u64, u64), i64> {
        match &self.scheduler {
            SchedulerState::Ql(ql) => ql.export_q_table(),
            _ => BTreeMap::new(),
        }
    }

    /// Imports a previously exported Q-table into the [`SchedulerMode::Ql`] scheduler.
    pub fn import_ql_table(&mut self, table: &BTreeMap<(u64, u64), i64>) {
        if let SchedulerState::Ql(ql) = &mut self.scheduler {
            ql.import_q_table(table);
        }
    }

    /// Reseeds the [`SchedulerMode::Ql`] exploration PRNG while preserving its learned Q-table.
    pub fn reseed_ql_preserving_table(&mut self, seed: Seed64) {
        if let SchedulerState::Ql(ql) = &mut self.scheduler {
            ql.reseed_preserving_q_table(seed);
        }
    }

    /// Read-only host OS RSS diagnostic (never mixed into deterministic simulation state).
    pub fn host_rss_bytes_diagnostic(&self) -> Option<usize> {
        detwasm_snap::process_rss_bytes()
    }

    /// Stores a binary payload frame (up to 64 KiB) in the cluster's contiguous [`NetFrameArena`].
    pub fn push_net_frame(&mut self, payload: &[u8]) -> Option<NetFrameRef> {
        self.net_frames.push(payload)
    }

    /// Reads a previously stored binary payload frame from [`Self::net_frames`].
    pub fn get_net_frame(&self, handle: NetFrameRef) -> Option<&[u8]> {
        self.net_frames.get(handle)
    }

    fn prune_trace_hashers(&mut self) {
        self.trace_hashers
            .retain(|id, _| self.snapshots.contains(*id));
    }

    /// Computes strictly deterministic memory usage tracked by the simulator (never mixing live
    /// host OS RSS into simulation state) and runs [`Self::check_memory_pressure`].
    pub fn evaluate_survival_now(&mut self) -> SurvivalTier {
        self.evaluate_survival_excluding(None)
    }

    fn evaluate_survival_excluding(&mut self, exclude_id: Option<SnapshotId>) -> SurvivalTier {
        let used = self
            .snapshots
            .tracked_bytes()
            .saturating_add(self.net_frames.len_bytes());
        let flag = self.emergency_stop_flag.clone();
        self.check_memory_pressure_excluding(used, flag.as_deref(), exclude_id)
    }

    /// Evaluates Apollo `1202` memory pressure against `used_bytes`, shedding `PU_CACHE` on
    /// `Tier1Yellow`, emitting `trace_kind::BAILOUT_1202` + pruning to budget on `Tier2Orange`,
    /// and deploying [`MemoryParachute`] with a zero-alloc `.detrepro` flush on `Tier3Red`.
    pub fn check_memory_pressure(
        &mut self,
        used_bytes: usize,
        emergency_flag: Option<&AtomicBool>,
    ) -> SurvivalTier {
        self.check_memory_pressure_excluding(used_bytes, emergency_flag, None)
    }

    fn check_memory_pressure_excluding(
        &mut self,
        used_bytes: usize,
        emergency_flag: Option<&AtomicBool>,
        exclude_id: Option<SnapshotId>,
    ) -> SurvivalTier {
        let tier = self.survival_ladder.evaluate(used_bytes, emergency_flag);
        match tier {
            SurvivalTier::Tier0Green => {}
            SurvivalTier::Tier1Yellow => {
                for id in self.snapshots.evict_cache_tier_excluding(exclude_id) {
                    self.trace_hashers.remove(&id);
                }
            }
            SurvivalTier::Tier2Orange => {
                let target = self
                    .snapshots
                    .memory_budget_bytes()
                    .map(|b| b / 2)
                    .unwrap_or(0);
                for id in self.snapshots.evict_to_budget_excluding(target, exclude_id) {
                    self.trace_hashers.remove(&id);
                }
                self.record_trace_full(
                    NodeId(node_sentinel::CLUSTER),
                    trace_kind::BAILOUT_1202,
                    trace_flags::FAULT_INJECTED,
                    None,
                    None,
                    &(used_bytes as u64).to_le_bytes(),
                );
            }
            SurvivalTier::Tier3Red => {
                for id in self.snapshots.evict_cache_tier_excluding(exclude_id) {
                    self.trace_hashers.remove(&id);
                }
                self.parachute_deployed = true;
                if let Some(ref mut parachute) = self.memory_parachute
                    && !parachute.is_deployed()
                {
                    let branch_hash = u64::from_le_bytes(
                        self.last_merkle_root[..8].try_into().unwrap_or([0u8; 8]),
                    );
                    let input = EmergencyReproInput {
                        seed: self.seed.0,
                        steps_executed: self.steps_executed,
                        sim_time_ns: self.now.0,
                        branch_hash,
                        reason: if emergency_flag
                            .is_some_and(|f| f.load(std::sync::atomic::Ordering::Acquire))
                        {
                            "emergency_signal"
                        } else {
                            "memory_limit_exceeded"
                        },
                        recent_trace: &self.trace_entries_v2,
                    };
                    let _ = parachute.trigger_and_flush(&input);
                }
            }
        }
        tier
    }

    /// Toggles buffering of [`TraceEntry`] and 64-byte [`TraceEntryV2`] records for `.dettrace` export.
    pub fn enable_trace_recording(&mut self, enabled: bool) {
        self.record_trace_entries = enabled;
    }

    /// Applies a recorded trace-prefix branch transition (`seed`, `net_rng`, `fault_rng`,
    /// `chaos`, and scheduler state) while preserving the active [`FaultTapeMode`] and
    /// `replay_cursor` for deterministic replay and fault-tape shrinking.
    pub fn apply_branch_replay(&mut self, branch_seed: Seed64, new_chaos: ChaosConfig) {
        self.seed = branch_seed;
        match self.rng_version {
            RngVersion::V2LemireUnbiased => {
                let root_key = branch_seed.derive_root_key();
                let mut hn = blake3::Hasher::new_keyed(&root_key);
                hn.update(b"detwasm-branch-net-v2:");
                hn.update(&branch_seed.0.to_le_bytes());
                self.net_rng = DetRng::from_seed(*hn.finalize().as_bytes(), 0);
                self.fault_rng = branch_seed.derive_stream_v2(b"detwasm-branch-fault-v2:", &[1]);
            }
            RngVersion::V1LegacyModulo => {
                let mut hn = blake3::Hasher::new();
                hn.update(b"detwasm-branch-net-v1:");
                hn.update(&branch_seed.0.to_le_bytes());
                self.net_rng = DetRng::from_seed_v1(*hn.finalize().as_bytes(), 0);

                let mut hf = blake3::Hasher::new();
                hf.update(b"detwasm-branch-fault-v1:");
                hf.update(&branch_seed.0.to_le_bytes());
                self.fault_rng = DetRng::from_seed_v1(*hf.finalize().as_bytes(), 1);
            }
        }

        self.chaos = new_chaos;
        self.scheduler = SchedulerState::for_mode(
            self.chaos.scheduler,
            branch_seed,
            self.nodes.len(),
            self.steps_executed,
        );
    }

    /// Forks the simulator's network/fault RNG streams, swaps the active [`ChaosConfig`],
    /// and switches to [`FaultTapeMode::Record`] at the current quiescent step for
    /// deterministic trace-prefix branching.
    pub fn fork_branch(&mut self, branch_seed: Seed64, new_chaos: ChaosConfig) {
        self.apply_branch_replay(branch_seed, new_chaos);
        self.scratch.reset_for_branch();
        self.fault_mode = FaultTapeMode::Record;
        self.replay_cursor = 0;
    }

    /// Symmetrically isolates `target` from all other nodes in the cluster immediately.
    pub fn isolate_node_now(&mut self, target: NodeId) {
        let n = self.nodes.len() as u32;
        if target.0 >= n {
            return;
        }
        self.matrix.set_isolated(target, true);
        self.sometimes.hit("network_partitioned");
        self.sometimes.hit("partition_injected");
        self.record_trace_full(
            target,
            trace_kind::PARTITION_ON,
            trace_flags::FAULT_INJECTED,
            None,
            None,
            &[1],
        );
    }

    /// Immediately heals all active network partitions across the cluster.
    pub fn heal_all_partitions_now(&mut self) {
        self.matrix = PartitionMatrix::all_open(self.nodes.len() as u32);
        self.sometimes.hit("partition_healed");
        self.record_trace_full(
            NodeId(node_sentinel::CLUSTER),
            trace_kind::PARTITION_OFF,
            trace_flags::FAULT_INJECTED,
            None,
            None,
            &[0],
        );
    }

    /// Schedules an immediate deterministic crash + restart for `target` at the current virtual clock.
    pub fn schedule_crash_now(&mut self, target: NodeId, restart_delay_ms: u64) {
        self.schedule_crash_with_reason(target, restart_delay_ms, CrashReason::InjectedPowerLoss);
    }

    /// Schedules an immediate deterministic crash + restart with an explicit [`CrashReason`].
    pub fn schedule_crash_with_reason(
        &mut self,
        target: NodeId,
        restart_delay_ms: u64,
        reason: CrashReason,
    ) {
        if (target.0 as usize) >= self.nodes.len() {
            return;
        }
        self.push_event(
            self.now,
            target,
            None,
            EventKind::CrashNode {
                restart_delay_ms,
                reason,
            },
        );
    }

    /// Returns the number of nodes in the cluster.
    pub fn num_nodes(&self) -> usize {
        self.nodes.len()
    }

    /// Switches fault mode and resets `replay_cursor` to `0`.
    pub fn set_fault_mode(&mut self, mut mode: FaultTapeMode) {
        mode.normalize();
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
        self.queue.push(ScheduledEvent {
            deliver_at,
            seq_id,
            target,
            target_incarnation,
            kind,
        });
        seq_id
    }

    fn record_trace_full(
        &mut self,
        target: NodeId,
        kind: u16,
        flags: u16,
        causal_parent_override: Option<u64>,
        existing_frame: Option<NetFrameRef>,
        payload_bytes: &[u8],
    ) -> SeqId {
        let trace_seq = self.next_trace_seq;
        self.next_trace_seq = self.next_trace_seq.saturating_add(1);

        let h = blake3::hash(payload_bytes);
        let mut payload_hash = [0u8; 16];
        payload_hash.copy_from_slice(&h.as_bytes()[..16]);

        self.trace_hasher.update(&self.now.0.to_le_bytes());
        self.trace_hasher.update(&trace_seq.to_le_bytes());
        self.trace_hasher.update(&target.0.to_le_bytes());
        self.trace_hasher.update(&kind.to_le_bytes());
        self.trace_hasher.update(&flags.to_le_bytes());
        self.trace_hasher
            .update(&(payload_bytes.len() as u32).to_le_bytes());
        self.trace_hasher.update(payload_bytes);

        let cur_node = node_sentinel::to_legacy_u16(target.0);
        if let Some((pk, pn)) = self.last_node_event.insert(cur_node, (kind, cur_node)) {
            self.hb_novelty.insert((pk, pn, kind, cur_node));
        }
        if let Some((gk, gn)) = self.last_global_event.replace((kind, cur_node))
            && (gn != cur_node || gk != kind)
        {
            self.hb_novelty.insert((gk, gn, kind, cur_node));
        }

        let local_prev = if (target.0 as usize) < self.last_node_seq.len() {
            let prev = self.last_node_seq[target.0 as usize];
            self.last_node_seq[target.0 as usize] = trace_seq;
            prev
        } else {
            0
        };
        let parent_seq_id = match causal_parent_override {
            Some(p) if p != 0 && p < trace_seq => p,
            _ => {
                if local_prev < trace_seq {
                    local_prev
                } else {
                    0
                }
            }
        };

        if self.record_trace_entries {
            let mut effective_flags = flags;
            if matches!(self.fault_mode, FaultTapeMode::ReplayAnchored(_))
                && (flags & trace_flags::FAULT_INJECTED) != 0
            {
                effective_flags |= trace_flags::ANCHORED;
            }
            let payload_ref = if let Some(frame_ref) = existing_frame {
                effective_flags |= trace_flags::HAS_SIDECAR;
                frame_ref.pack_u64()
            } else if !payload_bytes.is_empty() {
                if let Some(fr) = self.net_frames.push(payload_bytes) {
                    effective_flags |= trace_flags::HAS_SIDECAR;
                    fr.pack_u64()
                } else {
                    effective_flags |= trace_flags::TRUNCATED;
                    0
                }
            } else {
                0
            };
            self.trace_entries.push(TraceEntry {
                sim_time_ns: self.now.0,
                seq_id: trace_seq,
                node_id: cur_node,
                event_kind: kind,
                flags: u32::from(effective_flags),
                payload_ref,
                payload_hash,
                state_merkle_root: self.last_merkle_root,
            });
            let inc = self
                .nodes
                .get(target.0 as usize)
                .map(|n| n.incarnation().0)
                .unwrap_or(0);
            let v2 = TraceEntryV2::new(
                trace_seq,
                parent_seq_id,
                self.now.0,
                inc,
                target.0,
                0,
                kind,
                effective_flags,
                payload_bytes.len() as u32,
                payload_hash,
            );
            let v2_idx = self.trace_entries_v2.len();
            self.trace_entries_v2.push(v2);
            self.last_step_v2_idx = Some((SeqId(trace_seq), v2_idx));
        }
        SeqId(trace_seq)
    }

    fn drain_outbox(&mut self, src: NodeId, step_trace_seq: SeqId, outbox: HostOutbox) {
        let num_nodes = self.nodes.len() as u32;
        for msg in outbox.sent_msgs {
            // Isolate malformed guest destinations: never allow out-of-range NodeId to panic host.
            if msg.dst.0 >= num_nodes {
                continue;
            }
            if !self.matrix.is_open(src, msg.dst) {
                let mut drop_p = [0u8; 9];
                drop_p[0..4].copy_from_slice(&msg.dst.0.to_le_bytes());
                drop_p[4..8].copy_from_slice(&msg.msg_type.to_le_bytes());
                drop_p[8] = 1; // partition drop
                self.record_trace_full(
                    src,
                    trace_kind::MSG_DROPPED,
                    trace_flags::FAULT_INJECTED,
                    None,
                    None,
                    &drop_p,
                );
                continue;
            }
            let (dropped, delay_ms) = if self.use_orthogonal_prf {
                let edge_seq = self.edge_send_counts.entry((src.0, msg.dst.0)).or_insert(0);
                let cur_edge_seq = *edge_seq;
                *edge_seq += 1;
                let prf = self.seed.derive_orthogonal_prf();
                let drop_coord = PrfCoord {
                    domain: 1,
                    src: src.0,
                    dst: msg.dst.0,
                    edge_seq: cur_edge_seq,
                    sub_id: 0,
                };
                let is_drop = prf.chance_ppm(drop_coord, self.chaos.drop_prob_ppm);
                let lo = self.chaos.min_delay_ms;
                let hi = self.chaos.max_delay_ms.max(lo);
                let delay_coord = PrfCoord {
                    domain: 1,
                    src: src.0,
                    dst: msg.dst.0,
                    edge_seq: cur_edge_seq,
                    sub_id: 1,
                };
                let d_ms = prf.gen_range_u64(delay_coord, lo, hi);
                (is_drop, d_ms)
            } else {
                let is_drop = self.net_rng.chance_ppm(self.chaos.drop_prob_ppm);
                let d_ms = if is_drop {
                    0
                } else {
                    self.net_rng
                        .gen_range_u64(self.chaos.min_delay_ms, self.chaos.max_delay_ms)
                };
                (is_drop, d_ms)
            };
            if dropped {
                let mut drop_p = [0u8; 9];
                drop_p[0..4].copy_from_slice(&msg.dst.0.to_le_bytes());
                drop_p[4..8].copy_from_slice(&msg.msg_type.to_le_bytes());
                drop_p[8] = 2; // stochastic packet loss
                self.record_trace_full(
                    src,
                    trace_kind::MSG_DROPPED,
                    trace_flags::FAULT_INJECTED,
                    None,
                    None,
                    &drop_p,
                );
                continue;
            }
            let mut wire = [0u8; 20];
            wire[0..4].copy_from_slice(&msg.src.0.to_le_bytes());
            wire[4..8].copy_from_slice(&msg.msg_type.to_le_bytes());
            wire[8..12].copy_from_slice(&msg.term.to_le_bytes());
            wire[12..16].copy_from_slice(&msg.key.to_le_bytes());
            wire[16..20].copy_from_slice(&msg.val.to_le_bytes());
            let frame_ref = if self.record_trace_entries {
                self.net_frames.push(&wire)
            } else {
                None
            };
            let deliver_at = self.now.saturating_add(delay_ms.saturating_mul(1_000_000));
            let dst = msg.dst;
            let deliver_ev_seq = self.push_event(deliver_at, dst, None, EventKind::DeliverMsg(msg));
            self.msg_send_trace_seq
                .insert(deliver_ev_seq.0, step_trace_seq.0);
            if let Some(fr) = frame_ref {
                self.msg_frame_refs.insert(deliver_ev_seq.0, fr);
            }
        }

        for (term, key, val) in outbox.commits {
            self.sometimes.hit("commit_recorded");
            self.assertions.record_sometimes("commit_recorded", true);
            let mut p = [0u8; 12];
            p[0..4].copy_from_slice(&term.to_le_bytes());
            p[4..8].copy_from_slice(&key.to_le_bytes());
            p[8..12].copy_from_slice(&val.to_le_bytes());
            let commit_seq = self.record_trace_full(src, trace_kind::COMMIT, 0, None, None, &p);

            if let Some(&(hi_term, hi_node, hi_val)) = self.highest_committed_term_by_key.get(&key)
            {
                if term < hi_term {
                    let vseq =
                        self.record_trace_full(src, trace_kind::VIOLATION, 0, None, None, &p);
                    self.violations.push(InvariantViolation {
                        kind: "STALE_LEADER_SPLIT_BRAIN".to_string(),
                        sim_time_ns: self.now,
                        seq_id: vseq,
                        message: format!(
                            "Node {} committed key={} val={} in stale term={} AFTER Node {} already committed val={} in higher term={} at t={}ms",
                            src.0, key, val, term, hi_node.0, hi_val, hi_term, self.now.as_ms()
                        ),
                        wasm_backtrace: outbox.trap_frames.clone(),
                    });
                } else if term == hi_term && src != hi_node && val != hi_val {
                    let vseq =
                        self.record_trace_full(src, trace_kind::VIOLATION, 0, None, None, &p);
                    self.violations.push(InvariantViolation {
                        kind: "SAME_TERM_SPLIT_BRAIN".to_string(),
                        sim_time_ns: self.now,
                        seq_id: vseq,
                        message: format!(
                            "Node {} committed key={} val={} in term={} conflicting with Node {}'s val={} in the same term at t={}ms",
                            src.0, key, val, term, hi_node.0, hi_val, self.now.as_ms()
                        ),
                        wasm_backtrace: outbox.trap_frames.clone(),
                    });
                }
            }
            let _ = commit_seq;
            let replace = match self.highest_committed_term_by_key.get(&key) {
                Some(&(hi_term, _, hi_val)) => term > hi_term || (term == hi_term && val > hi_val),
                None => true,
            };
            if replace {
                self.highest_committed_term_by_key
                    .insert(key, (term, src, val));
            }
            self.commits.push(CommitRecord {
                sim_time_ns: self.now,
                seq_id: step_trace_seq,
                node: src,
                term,
                key,
                val,
            });
        }

        for id in outbox.always_passes {
            self.assertions.record_always(&id, true);
        }
        for id in outbox.sometimes_hits {
            self.sometimes.hit(&id);
            self.assertions.record_sometimes(&id, true);
        }
        for id in outbox.sometimes_misses {
            self.assertions.record_sometimes(&id, false);
        }
        for id in outbox.always_violations {
            self.assertions.record_always(&id, false);
            let vseq =
                self.record_trace_full(src, trace_kind::VIOLATION, 0, None, None, id.as_bytes());
            self.violations.push(InvariantViolation {
                kind: format!("ALWAYS_VIOLATION:{id}"),
                sim_time_ns: self.now,
                seq_id: vseq,
                message: format!("guest always!(`{id}`) evaluated to false on node {}", src.0),
                wasm_backtrace: outbox.trap_frames.clone(),
            });
        }
        for hit in outbox.guidance_hits {
            self.guidance.record(&hit, self.steps_executed, self.now);
        }
        self.scratch.cov_edges.clear();
        for edge in outbox.cov_edges {
            if self.scratch.cov_edges.insert(edge) {
                self.cov_edges.insert(edge);
            }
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
            self.assertions.record_unreachable(&id);
            let vseq =
                self.record_trace_full(src, trace_kind::VIOLATION, 0, None, None, id.as_bytes());
            self.violations.push(InvariantViolation {
                kind: format!("UNREACHABLE_HIT:{id}"),
                sim_time_ns: self.now,
                seq_id: vseq,
                message: format!("guest unreachable!(`{id}`) reached on node {}", src.0),
                wasm_backtrace: outbox.trap_frames.clone(),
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
                    to_enqueue.push((self.replay_cursor, tape[self.replay_cursor].clone()));
                    self.replay_cursor += 1;
                }
            }
            FaultTapeMode::ReplayAnchored(ref tape) => {
                while self.replay_cursor < tape.len()
                    && tape[self.replay_cursor].deliver_at <= self.now
                {
                    to_enqueue.push((self.replay_cursor, tape[self.replay_cursor].clone()));
                    self.replay_cursor += 1;
                }
            }
        }
        for (tape_idx, sf) in to_enqueue {
            let idx = sf.target.0 as usize;
            if idx >= self.nodes.len() {
                return Err(DetError::Simulation(format!(
                    "replay fault targets invalid NodeId({}) for cluster of {} nodes",
                    sf.target.0,
                    self.nodes.len()
                )));
            }
            let deliver_at = sf.deliver_at.max(self.now);
            let ev_seq = match sf.op {
                FaultOp::PartitionNode { isolated } => self.push_event(
                    deliver_at,
                    sf.target,
                    None,
                    EventKind::PartitionNode { isolated },
                ),
                FaultOp::CrashNode { restart_delay_ms } => {
                    let inc = self.nodes[idx].incarnation();
                    self.push_event(
                        deliver_at,
                        sf.target,
                        Some(inc),
                        EventKind::CrashNode {
                            restart_delay_ms,
                            reason: CrashReason::InjectedPowerLoss,
                        },
                    )
                }
            };
            if self.record_trace_entries {
                self.pending_replay_fault_ids.insert(ev_seq.0, tape_idx);
            }
        }
        Ok(())
    }

    fn enqueue_due_anchored_faults(&mut self) -> Result<(), DetError> {
        let horizon = self.queue.peek_min_time();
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
                to_enqueue.push((self.replay_cursor, tape[self.replay_cursor].clone()));
                self.replay_cursor += 1;
            }
        }
        for (tape_idx, sf) in to_enqueue {
            let idx = sf.target.0 as usize;
            if idx >= self.nodes.len() {
                return Err(DetError::Simulation(format!(
                    "replay fault targets invalid NodeId({}) for cluster of {} nodes",
                    sf.target.0,
                    self.nodes.len()
                )));
            }
            let deliver_at = sf.deliver_at.max(self.now);
            let ev_seq = match sf.op {
                FaultOp::PartitionNode { isolated } => self.push_event(
                    deliver_at,
                    sf.target,
                    None,
                    EventKind::PartitionNode { isolated },
                ),
                FaultOp::CrashNode { restart_delay_ms } => {
                    let inc = self.nodes[idx].incarnation();
                    self.push_event(
                        deliver_at,
                        sf.target,
                        Some(inc),
                        EventKind::CrashNode {
                            restart_delay_ms,
                            reason: CrashReason::InjectedPowerLoss,
                        },
                    )
                }
            };
            if self.record_trace_entries {
                self.pending_replay_fault_ids.insert(ev_seq.0, tape_idx);
            }
        }
        Ok(())
    }

    fn collect_window_candidates(&mut self, window_ms: u64) -> bool {
        let Some(first) = self.queue.pop() else {
            return false;
        };
        let window_end = first
            .deliver_at
            .saturating_add(window_ms.saturating_mul(1_000_000));
        self.scratch.candidates.clear();
        self.scratch.scratch_u32.clear();
        self.scratch.scratch_u32.push(first.target.0);
        self.scratch.candidates.push(first);
        while let Some(peek_t) = self.queue.peek_min_time() {
            if peek_t <= window_end {
                let ev = self.queue.pop().unwrap();
                self.scratch.scratch_u32.push(ev.target.0);
                self.scratch.candidates.push(ev);
            } else {
                break;
            }
        }
        true
    }

    fn pop_next_event(&mut self) -> Option<ScheduledEvent> {
        match self.chaos.scheduler {
            SchedulerMode::Fifo => self.queue.pop(),
            SchedulerMode::Pctcp { window_ms, .. } => {
                if !self.collect_window_candidates(window_ms) {
                    return None;
                }
                let mut candidates = std::mem::take(&mut self.scratch.candidates);
                // Strict Burckhardt PCT selection: pure priority order without aging or watermark overrides.
                let mut best_idx = 0usize;
                let lc0 = self
                    .lifecycle
                    .get(candidates[0].target.0 as usize)
                    .copied()
                    .unwrap_or(NodeLifecycle::Running);
                let prio_of = |node: NodeId| match &self.scheduler {
                    SchedulerState::Pctcp(p) => p.priority_of(node),
                    _ => 0,
                };
                let mut best_key = (
                    candidates[0].kind.is_eligible(lc0),
                    prio_of(candidates[0].target),
                    Reverse(candidates[0].deliver_at),
                    Reverse(candidates[0].seq_id),
                );
                for (i, c) in candidates.iter().enumerate().skip(1) {
                    let lc = self
                        .lifecycle
                        .get(c.target.0 as usize)
                        .copied()
                        .unwrap_or(NodeLifecycle::Running);
                    let key = (
                        c.kind.is_eligible(lc),
                        prio_of(c.target),
                        Reverse(c.deliver_at),
                        Reverse(c.seq_id),
                    );
                    if key > best_key {
                        best_key = key;
                        best_idx = i;
                    }
                }
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates.drain(..) {
                    self.queue.push(rem);
                }
                self.scratch.candidates = candidates;
                Some(chosen)
            }
            SchedulerMode::Urw { window_ms } => {
                if !self.collect_window_candidates(window_ms) {
                    return None;
                }
                let mut candidates = std::mem::take(&mut self.scratch.candidates);
                let best_idx = match &mut self.scheduler {
                    SchedulerState::Urw(u) => u.pick_index(&candidates, &self.lifecycle),
                    _ => 0,
                };
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates.drain(..) {
                    self.queue.push(rem);
                }
                self.scratch.candidates = candidates;
                Some(chosen)
            }
            SchedulerMode::Pos { window_ms } => {
                if !self.collect_window_candidates(window_ms) {
                    return None;
                }
                let mut candidates = std::mem::take(&mut self.scratch.candidates);
                let best_idx = match &mut self.scheduler {
                    SchedulerState::Pos(p) => p.pick_index(&candidates, &self.lifecycle),
                    _ => 0,
                };
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates.drain(..) {
                    self.queue.push(rem);
                }
                if let SchedulerState::Pos(p) = &mut self.scheduler
                    && p.needs_prune()
                {
                    let mut live_seqs = BTreeSet::new();
                    self.queue.for_each_seq_id(|seq| {
                        live_seqs.insert(seq);
                    });
                    p.retain_live_seqs(&live_seqs);
                }
                self.scratch.candidates = candidates;
                Some(chosen)
            }
            SchedulerMode::Dpor { window_ms } => {
                if !self.collect_window_candidates(window_ms) {
                    return None;
                }
                let mut candidates = std::mem::take(&mut self.scratch.candidates);
                let best_idx = match &mut self.scheduler {
                    SchedulerState::SleepSet(s) => s.pick_index(&candidates, &self.lifecycle),
                    _ => 0,
                };
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates.drain(..) {
                    self.queue.push(rem);
                }
                self.scratch.candidates = candidates;
                Some(chosen)
            }
            SchedulerMode::Ql { window_ms } => {
                if !self.collect_window_candidates(window_ms) {
                    return None;
                }
                let mut candidates = std::mem::take(&mut self.scratch.candidates);
                let best_idx = match &mut self.scheduler {
                    SchedulerState::Ql(ql) => ql.pick_index(
                        &candidates,
                        &self.lifecycle,
                        self.cov_edges.len(),
                        self.recorded_faults.len(),
                    ),
                    _ => 0,
                };
                let chosen = candidates.swap_remove(best_idx);
                for rem in candidates.drain(..) {
                    self.queue.push(rem);
                }
                self.scratch.candidates = candidates;
                Some(chosen)
            }
        }
    }

    /// Returns all invariant violations recorded so far in this simulation.
    pub fn violations(&self) -> &[InvariantViolation] {
        &self.violations
    }

    /// Configures the URW scheduler horizon when driving [`Self::step_once`] directly
    /// (for example in replay or shrinker loops) so URW weights match [`Self::run`].
    pub fn configure_urw_horizon(&mut self, max_steps: u64) {
        if self.steps_executed == 0
            && max_steps > 0
            && let SchedulerState::Urw(u) = &mut self.scheduler
        {
            u.configure_horizon(max_steps);
        }
    }

    /// Pops and executes the next earliest discrete event in the cluster queue.
    ///
    /// Returns `Ok(false)` when the event queue is empty.
    pub fn step_once(&mut self) -> Result<bool, DetError> {
        if self.parachute_deployed {
            return Ok(false);
        }
        if (self.steps_executed & 63) == 0
            && (self.snapshots.memory_budget_bytes().is_some()
                || self.emergency_stop_flag.is_some())
            && self.evaluate_survival_now() == SurvivalTier::Tier3Red
        {
            return Ok(false);
        }
        self.enqueue_due_anchored_faults()?;
        let Some(ev) = self.pop_next_event() else {
            return Ok(false);
        };
        // Keep virtual clock monotonic without jumping past earlier deferred events still waiting
        // in the queue under non-FIFO window schedulers (prevents clamping deferred events forward
        // or prematurely firing future `ReplayAnchored` faults).
        let target_now = match self.queue.peek_min_time() {
            Some(min_queued) if min_queued < ev.deliver_at => min_queued,
            _ => ev.deliver_at,
        };
        if target_now > self.now {
            self.now = target_now;
        }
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
            self.msg_send_trace_seq.remove(&ev.seq_id.0);
            self.msg_frame_refs.remove(&ev.seq_id.0);
            self.pending_replay_fault_ids.remove(&ev.seq_id.0);
            self.sometimes.hit("stale_event_dropped");
            self.record_trace_full(
                ev.target,
                trace_kind::STALE_DROPPED,
                trace_flags::STALE_DROPPED,
                None,
                None,
                &[],
            );
            if let SchedulerState::Ql(ql) = &mut self.scheduler {
                ql.clear_last_action();
            }
            self.inject_replay_faults_for_step(current_step)?;
            return Ok(true);
        }
        let prev_cov_len = self.cov_edges.len();
        let prev_hb_len = self.hb_novelty.len();
        if self.lifecycle[idx] == NodeLifecycle::Running {
            match &mut self.scheduler {
                SchedulerState::Pctcp(p) => {
                    if !matches!(ev.kind, EventKind::PartitionNode { .. }) {
                        p.on_step(current_step, ev.target);
                    }
                }
                SchedulerState::Urw(u) => u.on_step(ev.target),
                SchedulerState::Fifo
                | SchedulerState::Pos(_)
                | SchedulerState::SleepSet(_)
                | SchedulerState::Ql(_) => {}
            }
        }

        match ev.kind {
            EventKind::Tick => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if ev.target_incarnation.is_some() {
                        self.sometimes.hit("stale_event_dropped");
                        self.record_trace_full(
                            ev.target,
                            trace_kind::STALE_DROPPED,
                            trace_flags::STALE_DROPPED,
                            None,
                            None,
                            &[],
                        );
                    }
                    if let SchedulerState::Ql(ql) = &mut self.scheduler {
                        ql.clear_last_action();
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                let step_seq =
                    self.record_trace_full(ev.target, trace_kind::TICK, 0, None, None, &[]);
                let node_now = SimTimeNs(self.node_clocks[idx].read_monotonic_ns(self.now));
                let node_rt = self.node_clocks[idx].read_realtime_ns(self.now);
                self.nodes[idx].set_node_realtime_ns(node_rt);
                if let Some(budget) = self.node_fuel_budgets.get_mut(idx) {
                    budget.quantum = self.chaos.fuel_per_step;
                    budget.remaining = self.chaos.fuel_per_step;
                }
                let (outcome, outbox) =
                    self.nodes[idx].call_tick(node_now, self.chaos.fuel_per_step)?;
                let suppress_outbox = matches!(self.trap_policy, TrapPolicy::CrashNode { .. })
                    && matches!(
                        outcome,
                        StepOutcome::Trapped { .. } | StepOutcome::FuelExhausted { .. }
                    );
                self.account_fuel(step_seq, ev.target, &outcome, &outbox.trap_frames);
                if !suppress_outbox {
                    self.drain_outbox(ev.target, step_seq, outbox);

                    let inc = self.nodes[idx].incarnation();
                    let next_tick = self
                        .now
                        .max(ev.deliver_at)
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
                                EventKind::CrashNode {
                                    restart_delay_ms,
                                    reason: CrashReason::InjectedPowerLoss,
                                },
                            );
                        }
                    }
                }
            }
            EventKind::DeliverMsg(msg) => {
                let sender_trace_seq = self.msg_send_trace_seq.remove(&ev.seq_id.0);
                let frame_ref = self.msg_frame_refs.remove(&ev.seq_id.0);
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if ev.target_incarnation.is_some() {
                        self.sometimes.hit("stale_event_dropped");
                        self.record_trace_full(
                            ev.target,
                            trace_kind::STALE_DROPPED,
                            trace_flags::STALE_DROPPED,
                            None,
                            None,
                            &[],
                        );
                    }
                    if let SchedulerState::Ql(ql) = &mut self.scheduler {
                        ql.clear_last_action();
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                let mut fallback_wire = [0u8; 20];
                let wire_slice: [u8; 20] = if let Some(fr) = frame_ref
                    && let Some(bytes) = self.net_frames.get(fr)
                    && bytes.len() == 20
                {
                    let mut buf = [0u8; 20];
                    buf.copy_from_slice(bytes);
                    buf
                } else {
                    fallback_wire[0..4].copy_from_slice(&msg.src.0.to_le_bytes());
                    fallback_wire[4..8].copy_from_slice(&msg.msg_type.to_le_bytes());
                    fallback_wire[8..12].copy_from_slice(&msg.term.to_le_bytes());
                    fallback_wire[12..16].copy_from_slice(&msg.key.to_le_bytes());
                    fallback_wire[16..20].copy_from_slice(&msg.val.to_le_bytes());
                    fallback_wire
                };
                let step_seq = self.record_trace_full(
                    ev.target,
                    trace_kind::DELIVER_MSG,
                    0,
                    sender_trace_seq,
                    frame_ref,
                    &wire_slice,
                );
                let node_now = SimTimeNs(self.node_clocks[idx].read_monotonic_ns(self.now));
                let node_rt = self.node_clocks[idx].read_realtime_ns(self.now);
                self.nodes[idx].set_node_realtime_ns(node_rt);
                if let Some(budget) = self.node_fuel_budgets.get_mut(idx) {
                    budget.quantum = self.chaos.fuel_per_step;
                    budget.remaining = self.chaos.fuel_per_step;
                }
                let (outcome, outbox) =
                    self.nodes[idx].call_msg(node_now, &msg, self.chaos.fuel_per_step)?;
                let suppress_outbox = matches!(self.trap_policy, TrapPolicy::CrashNode { .. })
                    && matches!(
                        outcome,
                        StepOutcome::Trapped { .. } | StepOutcome::FuelExhausted { .. }
                    );
                self.account_fuel(step_seq, ev.target, &outcome, &outbox.trap_frames);
                if !suppress_outbox {
                    self.drain_outbox(ev.target, step_seq, outbox);
                }
            }
            EventKind::ClientWrite { key, val } => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if ev.target_incarnation.is_some() {
                        self.sometimes.hit("stale_event_dropped");
                        self.record_trace_full(
                            ev.target,
                            trace_kind::STALE_DROPPED,
                            trace_flags::STALE_DROPPED,
                            None,
                            None,
                            &[],
                        );
                    }
                    if let SchedulerState::Ql(ql) = &mut self.scheduler {
                        ql.clear_last_action();
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                let mut p = [0u8; 8];
                p[0..4].copy_from_slice(&key.to_le_bytes());
                p[4..8].copy_from_slice(&val.to_le_bytes());
                let step_seq =
                    self.record_trace_full(ev.target, trace_kind::CLIENT_WRITE, 0, None, None, &p);
                let node_now = SimTimeNs(self.node_clocks[idx].read_monotonic_ns(self.now));
                let node_rt = self.node_clocks[idx].read_realtime_ns(self.now);
                self.nodes[idx].set_node_realtime_ns(node_rt);
                if let Some(budget) = self.node_fuel_budgets.get_mut(idx) {
                    budget.quantum = self.chaos.fuel_per_step;
                    budget.remaining = self.chaos.fuel_per_step;
                }
                let (outcome, outbox) = self.nodes[idx].call_client_write(
                    node_now,
                    key,
                    val,
                    self.chaos.fuel_per_step,
                )?;
                let suppress_outbox = matches!(self.trap_policy, TrapPolicy::CrashNode { .. })
                    && matches!(
                        outcome,
                        StepOutcome::Trapped { .. } | StepOutcome::FuelExhausted { .. }
                    );
                self.account_fuel(step_seq, ev.target, &outcome, &outbox.trap_frames);
                if !suppress_outbox {
                    self.drain_outbox(ev.target, step_seq, outbox);
                }
            }
            EventKind::PartitionNode { isolated } => {
                if isolated {
                    self.sometimes.hit("partition_injected");
                }
                let fault_trace_seq = self.record_trace_full(
                    ev.target,
                    if isolated {
                        trace_kind::PARTITION_ON
                    } else {
                        trace_kind::PARTITION_OFF
                    },
                    trace_flags::FAULT_INJECTED,
                    None,
                    None,
                    &[u8::from(isolated)],
                );
                if let Some(tape_idx) = self.pending_replay_fault_ids.remove(&ev.seq_id.0) {
                    self.replayed_fault_seqs.insert(fault_trace_seq.0, tape_idx);
                }
                self.matrix.set_isolated(ev.target, isolated);
            }
            EventKind::CrashNode {
                restart_delay_ms,
                reason,
            } => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
                    if let SchedulerState::Ql(ql) = &mut self.scheduler {
                        ql.clear_last_action();
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                self.sometimes.hit("node_crashed");
                let reason_tag: u8 = match reason {
                    CrashReason::InjectedPowerLoss => 1,
                    CrashReason::FatalTrap => 2,
                    CrashReason::ExplicitShutdown => 3,
                };
                let mut payload = [0u8; 9];
                payload[0..8].copy_from_slice(&restart_delay_ms.to_le_bytes());
                payload[8] = reason_tag;
                let fault_trace_seq = self.record_trace_full(
                    ev.target,
                    trace_kind::NODE_CRASH,
                    trace_flags::FAULT_INJECTED,
                    None,
                    None,
                    &payload,
                );
                if let Some(tape_idx) = self.pending_replay_fault_ids.remove(&ev.seq_id.0) {
                    self.replayed_fault_seqs.insert(fault_trace_seq.0, tape_idx);
                }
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
                    if let SchedulerState::Ql(ql) = &mut self.scheduler {
                        ql.clear_last_action();
                    }
                    self.inject_replay_faults_for_step(current_step)?;
                    return Ok(true);
                }
                self.sometimes.hit("node_restarted");
                self.record_trace_full(
                    ev.target,
                    trace_kind::NODE_RESTART,
                    trace_flags::FAULT_INJECTED,
                    None,
                    None,
                    &[],
                );
                let next_inc = self.nodes[idx].incarnation().next();
                let new_rng =
                    self.seed
                        .derive_node_rng_versioned(ev.target, next_inc, self.rng_version);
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
        if let SchedulerState::Ql(ql) = &mut self.scheduler {
            let delta = (self.cov_edges.len().saturating_sub(prev_cov_len)
                + self.hb_novelty.len().saturating_sub(prev_hb_len)) as i64;
            ql.observe_reward(
                delta * 1_000,
                &self.lifecycle,
                self.cov_edges.len(),
                self.recorded_faults.len(),
            );
        }
        self.inject_replay_faults_for_step(current_step)?;
        Ok(true)
    }

    fn account_fuel(
        &mut self,
        step_seq: SeqId,
        target: NodeId,
        outcome: &StepOutcome,
        trap_frames: &[WasmTrapFrame],
    ) {
        let idx = target.0 as usize;
        let consumed_fuel = match outcome {
            StepOutcome::Completed { consumed_fuel }
            | StepOutcome::FuelExhausted { consumed_fuel }
            | StepOutcome::Trapped { consumed_fuel, .. } => *consumed_fuel,
        };
        let fuel_le = u32::try_from(consumed_fuel)
            .unwrap_or(u32::MAX)
            .to_le_bytes();
        if let Some((last_seq, v2_idx)) = self.last_step_v2_idx
            && last_seq == step_seq
            && let Some(v2) = self.trace_entries_v2.get_mut(v2_idx)
        {
            v2.fuel_consumed_le = fuel_le;
        } else if let Some(v2) = self
            .trace_entries_v2
            .iter_mut()
            .rev()
            .find(|e| u64::from_le_bytes(e.seq_id_le) == step_seq.0)
        {
            v2.fuel_consumed_le = fuel_le;
        }
        match outcome {
            StepOutcome::Completed { consumed_fuel } => {
                self.total_fuel = self.total_fuel.saturating_add(*consumed_fuel);
                if let Some(b) = self.node_fuel_budgets.get_mut(idx) {
                    b.remaining = b.remaining.saturating_sub(*consumed_fuel);
                    b.consumed_total = b.consumed_total.saturating_add(*consumed_fuel);
                }
            }
            StepOutcome::FuelExhausted { consumed_fuel } => {
                self.total_fuel = self.total_fuel.saturating_add(*consumed_fuel);
                if let Some(b) = self.node_fuel_budgets.get_mut(idx) {
                    b.remaining = 0;
                    b.consumed_total = b.consumed_total.saturating_add(*consumed_fuel);
                }
                self.record_trace_full(
                    target,
                    trace_kind::FUEL_EXHAUSTED,
                    0,
                    None,
                    None,
                    &consumed_fuel.to_le_bytes(),
                );
                match self.trap_policy {
                    TrapPolicy::Ignore => {}
                    TrapPolicy::RecordViolation => {
                        let vseq = self.record_trace_full(
                            target,
                            trace_kind::VIOLATION,
                            0,
                            None,
                            None,
                            b"FUEL_EXHAUSTED",
                        );
                        self.violations.push(InvariantViolation {
                            kind: "FUEL_EXHAUSTED".to_string(),
                            sim_time_ns: self.now,
                            seq_id: vseq,
                            message: format!(
                                "node {} exhausted step fuel budget ({consumed_fuel}) at t={}ms",
                                target.0,
                                self.now.as_ms()
                            ),
                            wasm_backtrace: trap_frames.to_vec(),
                        });
                    }
                    TrapPolicy::CrashNode { restart_delay_ms } => {
                        self.schedule_crash_with_reason(
                            target,
                            restart_delay_ms,
                            CrashReason::FatalTrap,
                        );
                    }
                }
            }
            StepOutcome::Trapped {
                consumed_fuel,
                reason,
                trap_frames: outcome_frames,
            } => {
                self.total_fuel = self.total_fuel.saturating_add(*consumed_fuel);
                if let Some(b) = self.node_fuel_budgets.get_mut(idx) {
                    b.remaining = b.remaining.saturating_sub(*consumed_fuel);
                    b.consumed_total = b.consumed_total.saturating_add(*consumed_fuel);
                }
                let reason_str = format!("{reason:?}");
                self.record_trace_full(
                    target,
                    trace_kind::GUEST_TRAP,
                    0,
                    None,
                    None,
                    reason_str.as_bytes(),
                );
                let frames = if !outcome_frames.is_empty() {
                    outcome_frames.clone()
                } else {
                    trap_frames.to_vec()
                };
                match self.trap_policy {
                    TrapPolicy::Ignore => {}
                    TrapPolicy::RecordViolation => {
                        let vseq = self.record_trace_full(
                            target,
                            trace_kind::VIOLATION,
                            0,
                            None,
                            None,
                            reason_str.as_bytes(),
                        );
                        self.violations.push(InvariantViolation {
                            kind: "GUEST_TRAP".to_string(),
                            sim_time_ns: self.now,
                            seq_id: vseq,
                            message: format!(
                                "node {} trapped at t={}ms: {reason_str}",
                                target.0,
                                self.now.as_ms()
                            ),
                            wasm_backtrace: frames,
                        });
                    }
                    TrapPolicy::CrashNode { restart_delay_ms } => {
                        self.schedule_crash_with_reason(
                            target,
                            restart_delay_ms,
                            CrashReason::FatalTrap,
                        );
                    }
                }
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
        self.configure_urw_horizon(max_steps);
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
        let root = self
            .snapshots
            .get(snap_id)
            .ok_or_else(|| {
                DetError::Snapshot(format!(
                    "final snapshot {snap_id:?} was evicted before reading cluster hash"
                ))
            })?
            .cluster_hash;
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
            assertions: {
                let mut m = self.assertions.clone();
                for (k, &v) in &self.sometimes.counts {
                    if !m.entries.contains_key(k) && v > 0 {
                        m.entries.insert(
                            k.clone(),
                            AssertionEntry {
                                id: k.clone(),
                                status: AssertionStatus::SometimesReached,
                                pass_count: v,
                                fail_count: 0,
                            },
                        );
                    }
                }
                m
            },
            guidance: self.guidance.clone(),
            trace_entries: self.trace_entries.clone(),
            trace_entries_v2: self.trace_entries_v2.clone(),
            cluster_merkle_root: root,
            trace_hash: PageHash(*self.trace_hasher.finalize().as_bytes()),
            hb_novelty: self.hb_novelty.clone(),
            cov_edges: self.cov_edges.to_btree_set(),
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

        let events = self.queue.snapshot_events();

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
            assertions: self.assertions.clone(),
            guidance: self.guidance.clone(),
            cov_edges: self.cov_edges.to_btree_set(),
            violations: self.violations.clone(),
            trace_entries_len: self.trace_entries.len(),
            trace_entries_v2_len: self.trace_entries_v2.len(),
            last_merkle_root: self.last_merkle_root,
            scheduler: self.scheduler.clone(),
            use_orthogonal_prf: self.use_orthogonal_prf,
            edge_send_counts: self.edge_send_counts.clone(),
            node_clocks: self.node_clocks.clone(),
            last_node_seq: self.last_node_seq.clone(),
            hb_novelty: self.hb_novelty.clone(),
            last_node_event: self.last_node_event.clone(),
            last_global_event: self.last_global_event,
            cov_prev_locs: self.nodes.iter().map(|n| n.cov_prev_loc()).collect(),
            seed: self.seed,
            chaos: self.chaos.clone(),
            fault_mode: self.fault_mode.clone(),
            trap_policy: self.trap_policy,
            trace_chunk: if self.record_trace_entries
                || !self.trace_entries.is_empty()
                || !self.trace_entries_v2.is_empty()
            {
                let entries_invalidated = self.trace_entries.len() < self.last_chunk_entries_len
                    || (self.last_chunk_entries_len > 0
                        && self
                            .trace_entries
                            .get(self.last_chunk_entries_len - 1)
                            .map(|e| e.seq_id)
                            != self.last_chunk_last_seq);
                let entries_v2_invalidated = self.trace_entries_v2.len()
                    < self.last_chunk_entries_v2_len
                    || (self.last_chunk_entries_v2_len > 0
                        && self
                            .trace_entries_v2
                            .get(self.last_chunk_entries_v2_len - 1)
                            .map(|e| e.seq_id())
                            != self.last_chunk_v2_last_seq);
                if entries_invalidated || entries_v2_invalidated {
                    // External truncate/clear/refill invalidated the cached delta cursor: rebuild root chunk.
                    let chunk = if self.trace_entries.is_empty() && self.trace_entries_v2.is_empty()
                    {
                        None
                    } else {
                        Some(Arc::new(TraceChunk {
                            parent: None,
                            entries: self.trace_entries.clone(),
                            entries_v2: self.trace_entries_v2.clone(),
                        }))
                    };
                    self.last_trace_chunk = chunk.clone();
                    self.last_chunk_entries_len = self.trace_entries.len();
                    self.last_chunk_entries_v2_len = self.trace_entries_v2.len();
                    self.last_chunk_last_seq = self.trace_entries.last().map(|e| e.seq_id);
                    self.last_chunk_v2_last_seq = self.trace_entries_v2.last().map(|e| e.seq_id());
                    chunk
                } else if self.trace_entries.len() > self.last_chunk_entries_len
                    || self.trace_entries_v2.len() > self.last_chunk_entries_v2_len
                {
                    let chunk = Arc::new(TraceChunk {
                        parent: self.last_trace_chunk.clone(),
                        entries: self.trace_entries[self.last_chunk_entries_len..].to_vec(),
                        entries_v2: self.trace_entries_v2[self.last_chunk_entries_v2_len..]
                            .to_vec(),
                    });
                    self.last_trace_chunk = Some(Arc::clone(&chunk));
                    self.last_chunk_entries_len = self.trace_entries.len();
                    self.last_chunk_entries_v2_len = self.trace_entries_v2.len();
                    self.last_chunk_last_seq = self.trace_entries.last().map(|e| e.seq_id);
                    self.last_chunk_v2_last_seq = self.trace_entries_v2.last().map(|e| e.seq_id());
                    Some(chunk)
                } else {
                    self.last_trace_chunk.clone()
                }
            } else {
                self.last_trace_chunk = None;
                self.last_chunk_entries_len = 0;
                self.last_chunk_entries_v2_len = 0;
                self.last_chunk_last_seq = None;
                self.last_chunk_v2_last_seq = None;
                None
            },
            net_frames_len: self.net_frames.len_bytes(),
            parachute_deployed: self.parachute_deployed,
            parachute_state: self
                .memory_parachute
                .as_ref()
                .map(MemoryParachute::snapshot_state),
            next_trace_seq: self.next_trace_seq,
            msg_send_trace_seq: self.msg_send_trace_seq.clone(),
            msg_frame_refs: self.msg_frame_refs.clone(),
            rng_version: self.rng_version,
            node_fuel_budgets: self.node_fuel_budgets.clone(),
            survival_ladder: self.survival_ladder.clone(),
            pending_replay_fault_ids: self.pending_replay_fault_ids.clone(),
        };

        let id = self
            .snapshots
            .insert(parent, self.now, node_snaps, sim_state);
        if let Some(snap) = self.snapshots.get(id) {
            self.last_merkle_root = snap.cluster_hash.0;
        }
        self.trace_hashers.insert(id, self.trace_hasher.clone());
        self.prune_trace_hashers();
        if self.snapshots.memory_budget_bytes().is_some() {
            let _ = self.evaluate_survival_excluding(Some(id));
            self.prune_trace_hashers();
        }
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
        let mut sorted_violations: Vec<&str> =
            st.violations.iter().map(|v| v.kind.as_str()).collect();
        sorted_violations.sort_unstable();
        h.update(&(sorted_violations.len() as u64).to_le_bytes());
        for kind in sorted_violations {
            h.update(&(kind.len() as u32).to_le_bytes());
            h.update(kind.as_bytes());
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
                EventKind::CrashNode {
                    restart_delay_ms, ..
                } => Some((3, ev.target.0, *restart_delay_ms, 0, 0, 0, 0)),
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
        self.queue.restore_from_events(st.now, &st.events);
        self.commits = st.commits.clone();
        self.highest_committed_term_by_key = st.highest_committed_term_by_key.clone();
        self.next_client_val = st.next_client_val;
        self.total_fuel = st.total_fuel;
        self.recorded_faults = st.recorded_faults.clone();
        self.pending_replay_fault_ids = st.pending_replay_fault_ids.clone();
        self.replayed_fault_seqs.clear();
        self.replay_cursor = st.replay_cursor;
        self.sometimes = st.sometimes.clone();
        self.assertions = st.assertions.clone();
        self.guidance = st.guidance.clone();
        self.cov_edges
            .restore_from_iter(st.cov_edges.iter().copied());
        self.scratch.reset_for_branch();
        // Reclaim any `net_frames` tail bytes beyond the highest watermark referenced by any
        // live snapshot (preserving sibling snapshot handles while preventing unbounded arena growth).
        let max_live_net_bytes = self
            .snapshots
            .iter_snapshots()
            .map(|snap| snap.sim_state.net_frames_len)
            .max()
            .unwrap_or(st.net_frames_len)
            .max(st.net_frames_len);
        self.net_frames.truncate_bytes(max_live_net_bytes);
        self.parachute_deployed = st.parachute_deployed;
        if let Some(ref mut parachute) = self.memory_parachute {
            if let Some(ref pstate) = st.parachute_state {
                parachute.restore_state(pstate);
            } else {
                parachute.restore_state(&MemoryParachuteState {
                    deployed: st.parachute_deployed,
                    flushed_json: String::new(),
                });
            }
        }
        self.next_trace_seq = st.next_trace_seq;
        self.msg_send_trace_seq = st.msg_send_trace_seq.clone();
        self.msg_frame_refs = st.msg_frame_refs.clone();
        self.rng_version = st.rng_version;
        self.node_fuel_budgets = if st.node_fuel_budgets.is_empty() {
            vec![FuelBudget::new(st.chaos.fuel_per_step); self.nodes.len()]
        } else {
            st.node_fuel_budgets.clone()
        };
        self.survival_ladder = st.survival_ladder.clone();
        self.seed = st.seed;
        self.chaos = st.chaos.clone();
        self.fault_mode = st.fault_mode.clone();
        self.trap_policy = st.trap_policy;
        self.violations = st.violations.clone();
        if st.trace_chunk.is_some() || (st.trace_entries_len == 0 && st.trace_entries_v2_len == 0) {
            if TraceChunk::is_ancestor_or_eq(
                st.trace_chunk.as_ref(),
                self.last_trace_chunk.as_ref(),
            ) && self.trace_entries.len() >= st.trace_entries_len
                && self.trace_entries_v2.len() >= st.trace_entries_v2_len
            {
                self.trace_entries.truncate(st.trace_entries_len);
                self.trace_entries_v2.truncate(st.trace_entries_v2_len);
            } else {
                let (v1, v2) = TraceChunk::materialize(st.trace_chunk.as_ref());
                self.trace_entries = v1;
                self.trace_entries_v2 = v2;
            }
            self.last_trace_chunk = st.trace_chunk.clone();
            self.last_chunk_entries_len = self.trace_entries.len();
            self.last_chunk_entries_v2_len = self.trace_entries_v2.len();
            self.last_chunk_last_seq = self.trace_entries.last().map(|e| e.seq_id);
            self.last_chunk_v2_last_seq = self.trace_entries_v2.last().map(|e| e.seq_id());
        } else {
            // Deserialized snapshot without in-memory TraceChunk: truncate and reset chunk cursor.
            self.trace_entries.truncate(st.trace_entries_len);
            self.trace_entries_v2.truncate(st.trace_entries_v2_len);
            self.last_trace_chunk = None;
            self.last_chunk_entries_len = 0;
            self.last_chunk_entries_v2_len = 0;
            self.last_chunk_last_seq = None;
            self.last_chunk_v2_last_seq = None;
        }
        self.last_step_v2_idx = None;
        self.last_merkle_root = snap.cluster_hash.0;
        self.scheduler = st.scheduler.clone();
        self.use_orthogonal_prf = st.use_orthogonal_prf;
        self.edge_send_counts = st.edge_send_counts.clone();
        self.node_clocks = st.node_clocks.clone();
        self.last_node_seq = st.last_node_seq.clone();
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scheduler::UrwState;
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
                reason: CrashReason::InjectedPowerLoss,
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
            always_passes: vec!["inv_ok".to_string()],
            always_violations: vec!["inv_a".to_string()],
            sometimes_hits: vec!["saw_recovery".to_string()],
            sometimes_misses: vec!["never_hit".to_string()],
            unreachable_hits: vec!["impossible_branch".to_string()],
            guidance_hits: vec![GuidanceHit::Numeric {
                id: "margin".into(),
                maximize: true,
                left: 8,
                right: 10,
            }],
            cov_edges: Vec::new(),
            cmp_distances: BTreeMap::new(),
            trap_frames: Vec::new(),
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
                maximize_true: true,
            },
            20,
            SimTimeNs::from_ms(20),
        );
        g2.record(
            &GuidanceHit::Bool {
                id: "some_alive".into(),
                true_count: 1,
                total_count: 4,
                maximize_true: false,
            },
            21,
            SimTimeNs::from_ms(21),
        );
        g1.merge(&g2);
        assert_eq!(g1.best_by_id["all_ok"].score, 500_000);
        assert_eq!(g1.best_by_id["some_alive"].score, 750_000);
        assert!(GuidanceHit::numeric_f64("nan", true, f64::NAN, 1.0).is_none());
        assert!(GuidanceHit::numeric_f32("nan", false, 1.0, f32::NAN).is_none());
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
        let SchedulerState::Pctcp(ref p) = cluster.scheduler else {
            panic!("expected Pctcp")
        };
        assert!(p.change_points.iter().all(|&cp| cp > 25));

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

    #[test]
    fn urw_restart_node_on_crashed_node_is_eligible_and_not_starved() {
        let mut urw = UrwState::new(Seed64(777), 2, 100);
        let cands = vec![
            ScheduledEvent {
                deliver_at: SimTimeNs::from_ms(1),
                seq_id: SeqId(1),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::RestartNode,
            },
            ScheduledEvent {
                deliver_at: SimTimeNs::from_ms(2),
                seq_id: SeqId(2),
                target: NodeId(1),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
        ];
        // Node 0 is Crashed, so RestartNode MUST be eligible alongside Node 1's Tick.
        let mut saw_restart = false;
        for _ in 0..32 {
            if urw.pick_index(&cands, &[NodeLifecycle::Crashed, NodeLifecycle::Running]) == 0 {
                saw_restart = true;
                break;
            }
        }
        assert!(
            saw_restart,
            "URW must consider RestartNode eligible on Crashed nodes"
        );
    }

    #[test]
    fn pctcp_strict_burckhardt_priority_holds_without_aging_override() {
        let seed = Seed64(808);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let chaos = ChaosConfig {
            scheduler: SchedulerMode::Pctcp {
                depth: 1,
                window_ms: 500,
            },
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let mut cluster = SimCluster::new(seed, nodes, chaos, 0).unwrap();
        let high_node = if let SchedulerState::Pctcp(ref p) = cluster.scheduler
            && p.priority_of(NodeId(0)) > p.priority_of(NodeId(1))
        {
            0u16
        } else {
            1u16
        };
        let low_node = 1 - high_node;
        cluster.enable_trace_recording(true);
        // Under strict Burckhardt PCT (depth=1, no aging override), high_node runs exclusively
        // while its re-armed ticks remain inside the 500ms window around low_node's tick.
        cluster.run(20, false).unwrap();
        let high_ticks = cluster
            .trace_entries
            .iter()
            .filter(|e| e.node_id == high_node && e.event_kind == trace_kind::TICK)
            .count();
        let low_ticks = cluster
            .trace_entries
            .iter()
            .filter(|e| e.node_id == low_node && e.event_kind == trace_kind::TICK)
            .count();
        assert!(
            high_ticks > 0 && low_ticks == 0,
            "expected strict priority without aging (high={high_ticks}, low={low_ticks})"
        );
    }

    #[test]
    fn trap_policy_records_violation_or_crashes_and_dropped_msgs_are_traced() {
        struct TrapNode {
            id: NodeId,
            inc: IncarnationId,
            fail_kind: u8, // 1 = Trap, 2 = FuelExhausted
        }
        impl SimNode for TrapNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(&mut self, _: u32, _: i32) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                _: SimTimeNs,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                let outcome = match self.fail_kind {
                    1 => StepOutcome::Trapped {
                        consumed_fuel: 5,
                        reason: detwasm_types::TrapReason::HostError("unreachable".to_string()),
                        trap_frames: Vec::new(),
                    },
                    2 => StepOutcome::FuelExhausted { consumed_fuel: 10 },
                    _ => StepOutcome::Completed { consumed_fuel: 1 },
                };
                Ok((outcome, HostOutbox::default()))
            }
            fn call_msg(
                &mut self,
                _: SimTimeNs,
                _: &NetMessage,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                Ok((
                    StepOutcome::Completed { consumed_fuel: 1 },
                    HostOutbox::default(),
                ))
            }
            fn call_client_write(
                &mut self,
                _: SimTimeNs,
                _: i32,
                _: i32,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                Ok((
                    StepOutcome::Completed { consumed_fuel: 1 },
                    HostOutbox::default(),
                ))
            }
            fn simulate_crash_and_restart(
                &mut self,
                next_inc: IncarnationId,
                _: DetRng,
            ) -> Result<(), DetError> {
                self.inc = next_inc;
                self.fail_kind = 0;
                Ok(())
            }
            fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
                let mem = PageTree::empty(4096);
                let globals = BTreeMap::new();
                let tables = BTreeMap::new();
                let rng = Seed64(1).derive_net_rng().snapshot();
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
                Ok(0)
            }
        }

        // 1) Default TrapPolicy::RecordViolation turns guest traps and fuel exhaustion into violations.
        let mut c = SimCluster::new(
            Seed64(909),
            vec![
                TrapNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    fail_kind: 1,
                },
                TrapNode {
                    id: NodeId(1),
                    inc: IncarnationId(0),
                    fail_kind: 2,
                },
            ],
            ChaosConfig::default(),
            0,
        )
        .unwrap();
        c.enable_trace_recording(true);
        c.run(2, false).unwrap();
        assert!(c.violations.iter().any(|v| v.kind == "GUEST_TRAP"));
        assert!(c.violations.iter().any(|v| v.kind == "FUEL_EXHAUSTED"));
        assert!(
            c.trace_entries
                .iter()
                .any(|e| e.event_kind == trace_kind::GUEST_TRAP)
        );
        assert!(
            c.trace_entries
                .iter()
                .any(|e| e.event_kind == trace_kind::FUEL_EXHAUSTED)
        );

        // 2) Dropped messages due to partition emit trace_kind::MSG_DROPPED.
        let mut c2 = SimCluster::new(
            Seed64(910),
            vec![
                MockNode::new(NodeId(0), Seed64(910), 1),
                MockNode::new(NodeId(1), Seed64(910), 2),
            ],
            ChaosConfig {
                drop_prob_ppm: 0,
                partition_prob_ppm: 0,
                crash_prob_ppm: 0,
                ..ChaosConfig::default()
            },
            0,
        )
        .unwrap();
        c2.enable_trace_recording(true);
        c2.isolate_node_now(NodeId(0));
        c2.run(5, false).unwrap();
        assert!(
            c2.trace_entries
                .iter()
                .any(|e| e.event_kind == trace_kind::MSG_DROPPED),
            "expected partitioned outbound message to emit trace_kind::MSG_DROPPED"
        );
    }

    #[test]
    fn pos_dpor_ql_orthogonal_prf_trace_v2_and_apollo_bailout_are_deterministic() {
        for sched in [
            SchedulerMode::Pos { window_ms: 40 },
            SchedulerMode::Dpor { window_ms: 40 },
            SchedulerMode::Ql { window_ms: 40 },
        ] {
            let chaos = ChaosConfig {
                scheduler: sched,
                ..ChaosConfig::default()
            };
            let run_once = || {
                let mut c = SimCluster::new(
                    Seed64(555),
                    vec![
                        MockNode::new(NodeId(0), Seed64(555), 1),
                        MockNode::new(NodeId(1), Seed64(555), 2),
                        MockNode::new(NodeId(2), Seed64(555), 3),
                    ],
                    chaos.clone(),
                    0,
                )
                .unwrap();
                c.set_orthogonal_prf(true);
                c.enable_trace_recording(true);
                c.set_memory_budget_bytes(Some(1024 * 1024));
                let rep = c.run(40, false).unwrap();
                assert_eq!(c.trace_entries_v2.len(), c.trace_entries.len());
                // At least one v2 trace entry should carry a non-zero parent_seq_id.
                assert!(c.trace_entries_v2.iter().any(|e| e.parent_seq_id() != 0));
                // Trigger Apollo Tier-2 bailout and verify BAILOUT_1202 trace emission.
                assert_eq!(
                    c.check_memory_pressure(860_000, None),
                    SurvivalTier::Tier2Orange
                );
                assert!(
                    c.trace_entries_v2
                        .iter()
                        .any(|e| e.kind() == trace_kind::BAILOUT_1202)
                );
                (rep.cluster_merkle_root, rep.trace_hash)
            };
            assert_eq!(
                run_once(),
                run_once(),
                "scheduler {sched:?} must be bit-exact"
            );
        }
    }

    #[test]
    fn node_clock_skew_net_frames_and_sqlite_oom_parachute_work_live_in_cluster() {
        struct ClockObserverNode {
            id: NodeId,
            inc: IncarnationId,
            rng: DetRng,
            observed_times: Vec<u64>,
        }
        impl SimNode for ClockObserverNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(&mut self, _: u32, _: i32) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                now: SimTimeNs,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                self.observed_times.push(now.0);
                let mut out = HostOutbox::default();
                out.cov_edges.push((now.0 % 100) as u32);
                Ok((StepOutcome::Completed { consumed_fuel: 1 }, out))
            }
            fn call_msg(
                &mut self,
                now: SimTimeNs,
                _: &NetMessage,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                self.observed_times.push(now.0);
                Ok((
                    StepOutcome::Completed { consumed_fuel: 1 },
                    HostOutbox::default(),
                ))
            }
            fn call_client_write(
                &mut self,
                now: SimTimeNs,
                _: i32,
                _: i32,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                self.observed_times.push(now.0);
                Ok((
                    StepOutcome::Completed { consumed_fuel: 1 },
                    HostOutbox::default(),
                ))
            }
            fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
                let mem = detwasm_snap::PageTree::empty(detwasm_snap::SNAP_PAGE_SIZE);
                let globals = std::sync::Arc::new(BTreeMap::new());
                let tables = std::sync::Arc::new(BTreeMap::new());
                let rng = self.rng.snapshot();
                let hash =
                    NodeSnapshot::compute_hash(self.id, self.inc, &mem, &globals, &tables, &rng);
                Ok((
                    NodeSnapshot {
                        node_id: self.id,
                        incarnation: self.inc,
                        memory: mem,
                        globals,
                        tables,
                        rng,
                        fault_rng: None,
                        state_hash: hash,
                    },
                    0,
                ))
            }
            fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError> {
                self.inc = snap.incarnation;
                self.rng = DetRng::restore(&snap.rng);
                Ok(0)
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
        }

        let seed = Seed64(1234);
        let nodes = vec![
            ClockObserverNode {
                id: NodeId(0),
                inc: IncarnationId(0),
                rng: seed.derive_node_rng(NodeId(0), IncarnationId(0)),
                observed_times: Vec::new(),
            },
            ClockObserverNode {
                id: NodeId(1),
                inc: IncarnationId(0),
                rng: seed.derive_node_rng(NodeId(1), IncarnationId(0)),
                observed_times: Vec::new(),
            },
        ];
        let mut cluster = SimCluster::new(seed, nodes, ChaosConfig::default(), 0).unwrap();
        cluster.enable_trace_recording(true);
        // Node 1 runs +10ms ahead with +10,000 ppm (+1%) drift!
        cluster.set_node_clock(
            NodeId(1),
            NodeClockConfig {
                offset_ns: 10_000_000,
                drift_ppm: 10_000,
                realtime_jump_ns: 0,
                realtime_drift_ppm: None,
            },
        );
        let frame_h = cluster
            .push_net_frame(b"detwasm-binary-frame-v0.4")
            .unwrap();
        assert_eq!(
            cluster.get_net_frame(frame_h).unwrap(),
            b"detwasm-binary-frame-v0.4"
        );
        let _ = cluster.run(10, false).unwrap();
        assert!(
            cluster.nodes[1].observed_times[0] > cluster.nodes[0].observed_times[0] + 10_000_000,
            "node 1 must observe its affine skewed/drifting clock inside call_tick"
        );
        assert!(!cluster.cov_edges.is_empty());

        // SQLite-style OOM self-test: arm tight memory budget + MemoryParachute, push pressure
        // past 90% and prove step_once deploys the parachute cleanly with valid JSON and 0 panics.
        let tmp = std::env::temp_dir().join(format!(
            "detwasm_oom_selftest_{}.detrepro",
            std::process::id()
        ));
        let file = std::fs::File::create(&tmp).unwrap();
        cluster.set_memory_parachute(Some(MemoryParachute::new(
            DEFAULT_PARACHUTE_RESERVE_BYTES,
            Some(file),
        )));
        cluster.set_memory_budget_bytes(Some(1024));
        // Push a 2 KiB frame so live arena usage exceeds 90% of the 1 KiB budget.
        let _ = cluster.push_net_frame(&[0xABu8; 2048]);
        // Force step alignment at a multiple of 64 so step_once evaluates the survival ladder automatically.
        cluster.steps_executed = 64;
        let stepped = cluster.step_once().unwrap();
        assert!(!stepped, "Tier3Red must halt step_once cleanly without OOM");
        assert!(cluster.is_parachute_deployed());
        let flushed = cluster
            .last_emergency_repro_json()
            .expect("parachute must flush emergency .detrepro JSON");
        assert!(flushed.contains("\"emergency_parachute\":true"));
        assert!(flushed.contains("\"reason\":\"memory_limit_exceeded\""));
        let on_disk = std::fs::read_to_string(&tmp).unwrap();
        assert_eq!(on_disk, flushed);
        let _ = std::fs::remove_file(&tmp);

        // Rewinding to a snapshot taken before Tier3Red MUST restore `parachute_deployed = false`
        // so `step_once()` can resume cleanly!
        let mut c2 = SimCluster::new(
            Seed64(1235),
            vec![
                MockNode::new(NodeId(0), Seed64(1235), 1),
                MockNode::new(NodeId(1), Seed64(1235), 2),
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        let (pre_oom_snap, _) = c2.snapshot(None).unwrap();
        c2.set_memory_budget_bytes(Some(1024));
        assert_eq!(c2.check_memory_pressure(2048, None), SurvivalTier::Tier3Red);
        assert!(c2.is_parachute_deployed());
        assert!(!c2.step_once().unwrap());
        c2.set_memory_budget_bytes(None);
        c2.restore(pre_oom_snap).unwrap();
        assert!(!c2.is_parachute_deployed());
        assert!(
            c2.step_once().unwrap(),
            "step_once must resume after rewind"
        );
    }

    #[test]
    fn trace_v2_has_no_self_loops_and_links_cross_node_message_causality() {
        let seed = Seed64(4242);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 7),
                MockNode::new(NodeId(1), seed, 8),
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.enable_trace_recording(true);
        c.run(12, false).unwrap();

        let mut seen_seqs = BTreeSet::new();
        for ev in &c.trace_entries_v2 {
            assert!(ev.seq_id() > 0, "trace_seq must be non-zero");
            assert!(
                seen_seqs.insert(ev.seq_id()),
                "duplicate TraceEntryV2 seq_id {}",
                ev.seq_id()
            );
            assert!(
                ev.parent_seq_id() < ev.seq_id(),
                "self-loop or forward parent detected: seq={} parent={}",
                ev.seq_id(),
                ev.parent_seq_id()
            );
        }
        // Verify DeliverMsg on node 1 points back to sender node 0's trace seq (cross-node causality).
        let deliver = c
            .trace_entries_v2
            .iter()
            .find(|e| e.kind() == trace_kind::DELIVER_MSG && e.node_id() == 1)
            .expect("node 1 must receive DeliverMsg from node 0");
        let parent = c
            .trace_entries_v2
            .iter()
            .find(|e| e.seq_id() == deliver.parent_seq_id())
            .expect("DeliverMsg parent must exist in trace_entries_v2");
        assert_eq!(
            parent.node_id(),
            0,
            "DeliverMsg on node 1 must causally link to sender node 0"
        );
        // Verify packed TraceEntry.payload_ref is non-zero and unpacks to exact wire payload in net_frames.
        let deliver_v1 = c
            .trace_entries
            .iter()
            .find(|e| e.event_kind == trace_kind::DELIVER_MSG && e.node_id == 1)
            .unwrap();
        let handle = NetFrameRef::unpack_u64(deliver_v1.payload_ref)
            .expect("DeliverMsg payload_ref must unpack cleanly");
        assert_eq!(c.get_net_frame(handle).unwrap().len(), 20);
    }

    #[test]
    fn trap_policy_crash_node_suppresses_partial_outbox_messages_and_commits() {
        struct PartialTrapNode {
            id: NodeId,
            inc: IncarnationId,
            rng: DetRng,
            trapped_once: bool,
        }
        impl SimNode for PartialTrapNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(&mut self, _: u32, _: i32) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                _: SimTimeNs,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                if self.id.0 == 0 && !self.trapped_once {
                    self.trapped_once = true;
                    let mut out = HostOutbox::default();
                    out.sent_msgs.push(NetMessage {
                        src: NodeId(0),
                        dst: NodeId(1),
                        msg_type: 9,
                        term: 1,
                        key: 1,
                        val: 999,
                    });
                    out.commits.push((1, 1, 999));
                    return Ok((
                        StepOutcome::Trapped {
                            consumed_fuel: 10,
                            reason: detwasm_types::TrapReason::HostError("panic".into()),
                            trap_frames: Vec::new(),
                        },
                        out,
                    ));
                }
                Ok((
                    StepOutcome::Completed { consumed_fuel: 1 },
                    HostOutbox::default(),
                ))
            }
            fn call_msg(
                &mut self,
                _: SimTimeNs,
                _: &NetMessage,
                _: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                Ok((
                    StepOutcome::Completed { consumed_fuel: 1 },
                    HostOutbox::default(),
                ))
            }
            fn call_client_write(
                &mut self,
                _: SimTimeNs,
                _: i32,
                _: i32,
                _: u64,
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
                let globals = Arc::new(BTreeMap::new());
                let tables = Arc::new(BTreeMap::new());
                let rng = self.rng.snapshot();
                let hash =
                    NodeSnapshot::compute_hash(self.id, self.inc, &mem, &globals, &tables, &rng);
                Ok((
                    NodeSnapshot {
                        node_id: self.id,
                        incarnation: self.inc,
                        memory: mem,
                        globals,
                        tables,
                        rng,
                        fault_rng: None,
                        state_hash: hash,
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

        let seed = Seed64(5151);
        let mut c = SimCluster::new(
            seed,
            vec![
                PartialTrapNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(0), IncarnationId(0)),
                    trapped_once: false,
                },
                PartialTrapNode {
                    id: NodeId(1),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(1), IncarnationId(0)),
                    trapped_once: false,
                },
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.set_trap_policy(TrapPolicy::CrashNode {
            restart_delay_ms: 20,
        });
        c.enable_trace_recording(true);
        c.run(10, false).unwrap();
        assert!(
            c.commits.is_empty(),
            "crashed step partial commits must be discarded"
        );
        assert!(
            !c.trace_entries
                .iter()
                .any(|e| e.event_kind == trace_kind::DELIVER_MSG),
            "crashed step partial outbound messages must be discarded"
        );
    }

    #[test]
    fn swarm_profile_samples_pos_dpor_and_ql_and_survival_ignores_host_rss() {
        let base = ChaosConfig::default();
        let mut regimes = BTreeSet::new();
        for s in 0..200u64 {
            let prof = SwarmProfile::sample(Seed64(s), &base);
            let applied = prof.apply(&base);
            regimes.insert(prof.regime.clone());
            if prof.regime == "pos_race" {
                assert!(matches!(applied.scheduler, SchedulerMode::Pos { .. }));
            } else if prof.regime == "dpor_minimal" {
                assert!(matches!(applied.scheduler, SchedulerMode::Dpor { .. }));
            } else if prof.regime == "ql_guided" {
                assert!(matches!(applied.scheduler, SchedulerMode::Ql { .. }));
            }
        }
        assert!(regimes.contains("pos_race"));
        assert!(regimes.contains("dpor_minimal"));
        assert!(regimes.contains("ql_guided"));

        // Verify evaluate_survival_now stays deterministic regardless of host OS RSS (> 16 MiB budget).
        let seed = Seed64(7777);
        let mut c = SimCluster::new(
            seed,
            vec![MockNode::new(NodeId(0), seed, 1)],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.set_memory_budget_bytes(Some(16 * 1024 * 1024));
        assert_eq!(
            c.evaluate_survival_now(),
            SurvivalTier::Tier0Green,
            "evaluate_survival_now must use deterministic tracked bytes, never live host OS RSS"
        );
    }

    #[test]
    fn tick_trap_under_crash_node_still_runs_ql_reward_and_replay_faults() {
        struct TrapOnTickNode {
            id: NodeId,
            inc: IncarnationId,
            rng: DetRng,
            trap_once: bool,
        }

        impl SimNode for TrapOnTickNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(&mut self, _: u32, _: i32) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                _now: SimTimeNs,
                _fuel: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                if !self.trap_once && self.id == NodeId(0) {
                    self.trap_once = true;
                    return Ok((
                        StepOutcome::Trapped {
                            consumed_fuel: 42,
                            reason: detwasm_types::TrapReason::HostError("trap".into()),
                            trap_frames: Vec::new(),
                        },
                        HostOutbox::default(),
                    ));
                }
                Ok((
                    StepOutcome::Completed { consumed_fuel: 5 },
                    HostOutbox::default(),
                ))
            }
            fn call_msg(
                &mut self,
                _now: SimTimeNs,
                _msg: &NetMessage,
                _fuel: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                Ok((
                    StepOutcome::Completed { consumed_fuel: 5 },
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
                    StepOutcome::Completed { consumed_fuel: 5 },
                    HostOutbox::default(),
                ))
            }
            fn simulate_crash_and_restart(
                &mut self,
                new_incarnation: IncarnationId,
                new_rng: DetRng,
            ) -> Result<(), DetError> {
                self.inc = new_incarnation;
                self.rng = new_rng;
                Ok(())
            }
            fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
                let mem = PageTree::empty(4096);
                let globals = Arc::new(BTreeMap::new());
                let tables = Arc::new(BTreeMap::new());
                let rng = self.rng.snapshot();
                let hash = mem.root_hash;
                Ok((
                    NodeSnapshot {
                        node_id: self.id,
                        incarnation: self.inc,
                        memory: mem,
                        globals,
                        tables,
                        rng,
                        fault_rng: None,
                        state_hash: hash,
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

        let seed = Seed64(6060);
        let mut chaos = quiet_chaos();
        chaos.scheduler = SchedulerMode::Ql { window_ms: 50 };
        let mut c = SimCluster::new(
            seed,
            vec![
                TrapOnTickNode {
                    id: NodeId(0),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(0), IncarnationId(0)),
                    trap_once: false,
                },
                TrapOnTickNode {
                    id: NodeId(1),
                    inc: IncarnationId(0),
                    rng: seed.derive_node_rng(NodeId(1), IncarnationId(0)),
                    trap_once: false,
                },
            ],
            chaos,
            0,
        )
        .unwrap();
        c.set_trap_policy(TrapPolicy::CrashNode {
            restart_delay_ms: 20,
        });
        c.enable_trace_recording(true);
        // Schedule a replay fault at step 0 and step 1 so whichever step executes the trapping
        // Node 0 tick MUST still advance replay_cursor and enqueue the replay fault.
        c.set_fault_mode(FaultTapeMode::Replay(vec![
            ScheduledFault {
                trigger_step: 0,
                deliver_at: SimTimeNs(15_000_000),
                target: NodeId(1),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs(16_000_000),
                target: NodeId(1),
                op: FaultOp::PartitionNode { isolated: false },
            },
        ]));

        // Run until Node 0 traps on its first Tick (within first 2 steps).
        assert!(c.step_once().unwrap());
        assert!(c.step_once().unwrap());
        assert_eq!(
            c.replay_cursor, 2,
            "inject_replay_faults_for_step must still run on Tick trap under CrashNode"
        );
        assert!(
            !c.export_ql_table().is_empty(),
            "ql.observe_reward must still run on Tick trap under CrashNode"
        );
    }

    #[test]
    fn snapshot_restore_roundtrip_preserves_node_fuel_budgets_and_survival_ladder() {
        let seed = Seed64(4444);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 2),
            ],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.set_memory_budget_bytes(Some(100_000));
        // Advance a few steps to accumulate fuel consumption.
        for _ in 0..4 {
            assert!(c.step_once().unwrap());
        }
        // Trigger a Tier2Orange bailout transition on survival_ladder before snapshotting.
        assert_eq!(
            c.survival_ladder.evaluate(85_000, None),
            SurvivalTier::Tier2Orange
        );
        assert_eq!(c.survival_ladder.bailout_1202_count(), 1);
        let budgets_at_snap = (
            c.node_fuel_budget(NodeId(0)).unwrap(),
            c.node_fuel_budget(NodeId(1)).unwrap(),
        );
        assert!(budgets_at_snap.0.consumed_total > 0);
        let ladder_at_snap = c.survival_ladder.clone();

        let (snap_id, _) = c.snapshot(None).unwrap();

        // Mutate both fuel budgets and survival_ladder after the snapshot.
        for _ in 0..4 {
            assert!(c.step_once().unwrap());
        }
        assert_eq!(
            c.survival_ladder.evaluate(50_000, None),
            SurvivalTier::Tier0Green
        );
        assert_eq!(
            c.survival_ladder.evaluate(86_000, None),
            SurvivalTier::Tier2Orange
        );
        assert_eq!(c.survival_ladder.bailout_1202_count(), 2);
        assert_ne!(
            c.node_fuel_budget(NodeId(0)).unwrap().consumed_total,
            budgets_at_snap.0.consumed_total
        );

        // Restore must faithfully restore both `node_fuel_budgets` and `survival_ladder`.
        c.restore(snap_id).unwrap();
        assert_eq!(c.node_fuel_budget(NodeId(0)).unwrap(), budgets_at_snap.0);
        assert_eq!(c.node_fuel_budget(NodeId(1)).unwrap(), budgets_at_snap.1);
        assert_eq!(c.survival_ladder, ladder_at_snap);
        assert_eq!(c.survival_ladder.bailout_1202_count(), 1);
        assert_eq!(c.survival_ladder.last_tier(), SurvivalTier::Tier2Orange);
    }

    #[test]
    fn non_fifo_window_reordering_does_not_clamp_deferred_events_or_fire_anchored_faults_early() {
        let seed = Seed64(8080);
        let mut chaos = quiet_chaos();
        chaos.tick_interval_ms = 50;
        chaos.scheduler = SchedulerMode::Pctcp {
            depth: 2,
            window_ms: 45,
        };
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 2),
            ],
            chaos,
            0,
        )
        .unwrap();
        c.enable_trace_recording(true);
        // Clear initial ticks and insert two explicit events:
        // - Lower-priority node at t = 10ms
        // - Higher-priority node at t = 50ms
        // And an anchored fault at t = 30ms (strictly between 10ms and 50ms).
        c.queue.clear();
        let high_node = if let SchedulerState::Pctcp(ref p) = c.scheduler
            && p.priority_of(NodeId(0)) > p.priority_of(NodeId(1))
        {
            NodeId(0)
        } else {
            NodeId(1)
        };
        let low_node = if high_node == NodeId(0) {
            NodeId(1)
        } else {
            NodeId(0)
        };
        c.push_event(SimTimeNs(10_000_000), low_node, None, EventKind::Tick);
        c.push_event(SimTimeNs(50_000_000), high_node, None, EventKind::Tick);
        c.set_fault_mode(FaultTapeMode::ReplayAnchored(vec![ScheduledFault {
            trigger_step: 0,
            deliver_at: SimTimeNs(30_000_000),
            target: low_node,
            op: FaultOp::PartitionNode { isolated: true },
        }]));

        // Step 1: PCTCP picks `high_node` (deliver_at = 50ms) ahead of `low_node` (deliver_at = 10ms).
        // `self.now` MUST NOT jump to 50ms past the deferred 10ms event, and the 30ms anchored
        // fault MUST NOT fire prematurely!
        assert!(c.step_once().unwrap());
        assert_eq!(
            c.now,
            SimTimeNs(10_000_000),
            "clock must not jump past deferred earlier event at 10ms"
        );
        assert_eq!(
            c.replay_cursor, 0,
            "30ms ReplayAnchored fault must not fire prematurely at 10ms"
        );

        // Step 2: Deferred `low_node` event runs at its true 10ms timestamp (not clamped to 50ms).
        assert!(c.step_once().unwrap());
        assert_eq!(c.now, SimTimeNs(10_000_000));
        assert_eq!(c.replay_cursor, 0);

        // Step 3: Now the earliest queued event is > 30ms, so the 30ms anchored fault becomes due.
        assert!(c.step_once().unwrap());
        assert_eq!(c.replay_cursor, 1);
    }

    #[test]
    fn account_fuel_records_trace_v2_fuel_consumed_on_fuel_exhausted_and_trapped() {
        struct OutcomeNode {
            id: NodeId,
            inc: IncarnationId,
            rng: DetRng,
            step: usize,
        }

        impl SimNode for OutcomeNode {
            fn node_id(&self) -> NodeId {
                self.id
            }
            fn incarnation(&self) -> IncarnationId {
                self.inc
            }
            fn is_quiescent(&self) -> bool {
                true
            }
            fn call_init(&mut self, _: u32, _: i32) -> Result<StepOutcome, DetError> {
                Ok(StepOutcome::Completed { consumed_fuel: 1 })
            }
            fn call_tick(
                &mut self,
                _now: SimTimeNs,
                _fuel: u64,
            ) -> Result<(StepOutcome, HostOutbox), DetError> {
                self.step += 1;
                let outcome = match self.step {
                    1 => StepOutcome::FuelExhausted { consumed_fuel: 777 },
                    2 => StepOutcome::Trapped {
                        consumed_fuel: 333,
                        reason: detwasm_types::TrapReason::HostError("trap".into()),
                        trap_frames: Vec::new(),
                    },
                    _ => StepOutcome::Completed { consumed_fuel: 111 },
                };
                Ok((outcome, HostOutbox::default()))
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
                new_incarnation: IncarnationId,
                new_rng: DetRng,
            ) -> Result<(), DetError> {
                self.inc = new_incarnation;
                self.rng = new_rng;
                Ok(())
            }
            fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError> {
                let mem = PageTree::empty(4096);
                let globals = Arc::new(BTreeMap::new());
                let tables = Arc::new(BTreeMap::new());
                let rng = self.rng.snapshot();
                let hash = mem.root_hash;
                Ok((
                    NodeSnapshot {
                        node_id: self.id,
                        incarnation: self.inc,
                        memory: mem,
                        globals,
                        tables,
                        rng,
                        fault_rng: None,
                        state_hash: hash,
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

        let seed = Seed64(9191);
        let mut c = SimCluster::new(
            seed,
            vec![OutcomeNode {
                id: NodeId(0),
                inc: IncarnationId(0),
                rng: seed.derive_node_rng(NodeId(0), IncarnationId(0)),
                step: 0,
            }],
            quiet_chaos(),
            0,
        )
        .unwrap();
        c.set_trap_policy(TrapPolicy::Ignore);
        c.enable_trace_recording(true);
        for _ in 0..3 {
            assert!(c.step_once().unwrap());
        }
        let tick_fuels: Vec<u32> = c
            .trace_entries_v2
            .iter()
            .filter(|e| e.kind() == trace_kind::TICK)
            .map(|e| e.fuel_consumed())
            .collect();
        assert_eq!(
            tick_fuels,
            vec![777, 333, 111],
            "TraceEntryV2::fuel_consumed_le must be recorded on FuelExhausted, Trapped, and Completed"
        );
    }

    #[test]
    fn run_with_probe_does_not_panic_under_tier2_survival_pressure() {
        let seed = Seed64(4242);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut c = SimCluster::new(seed, nodes, quiet_chaos(), 0).unwrap();
        // Set a tiny budget so the final snapshot inside run_with_probe immediately crosses Tier2Orange.
        c.set_memory_budget_bytes(Some(1024));
        let report = c.run_with_probe(5, false, |_, _, _, _| {}).unwrap();
        assert_eq!(report.steps, 5);
        assert_eq!(
            c.snapshots.len(),
            0,
            "final snapshot should be released cleanly"
        );
    }

    #[test]
    fn trace_hashers_pruned_on_internal_snapshot_eviction() {
        let seed = Seed64(5151);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut c = SimCluster::new(seed, nodes, quiet_chaos(), 0).unwrap();

        let (s1, _) = c.snapshot(None).unwrap();
        let (s2, _) = c.snapshot(None).unwrap();
        let (s3, _) = c.snapshot(None).unwrap();
        assert_eq!(c.trace_hashers.len(), 3);
        assert_eq!(c.snapshots.len(), 3);

        // Tightening the budget evicts old snapshots internally via SnapshotStore::set_memory_budget_bytes.
        c.set_memory_budget_bytes(Some(1));
        assert!(
            c.snapshots.len() < 3,
            "budget eviction must evict unretained Frontier leaves"
        );
        assert_eq!(
            c.trace_hashers.len(),
            c.snapshots.len(),
            "trace_hashers must be pruned on set_memory_budget_bytes eviction"
        );

        // Further snapshot inserts under budget must keep trace_hashers synced with live snapshots.
        let (s4, _) = c.snapshot(None).unwrap();
        assert!(c.snapshots.contains(s4));
        assert_eq!(
            c.trace_hashers.len(),
            c.snapshots.len(),
            "trace_hashers must stay synced after insert budget/survival eviction"
        );
        let _ = (s1, s2, s3);
    }

    #[test]
    fn restore_keeps_shared_net_frame_arena_valid_for_other_snapshots() {
        let seed = Seed64(6161);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut c = SimCluster::new(seed, nodes, quiet_chaos(), 0).unwrap();

        let (snap_a, _) = c.snapshot(None).unwrap();
        let frame_b = c.push_net_frame(b"branch-b-payload").unwrap();
        let (snap_b, _) = c.snapshot(Some(snap_a)).unwrap();

        // Restore back to snap_a and push a different frame on branch C.
        c.restore(snap_a).unwrap();
        let frame_c = c.push_net_frame(b"branch-c-payload").unwrap();
        assert_eq!(
            c.get_net_frame(frame_c),
            Some(b"branch-c-payload".as_slice())
        );

        // Frame from live sibling snap_b must still resolve intact.
        assert_eq!(
            c.get_net_frame(frame_b),
            Some(b"branch-b-payload".as_slice()),
            "restore must not truncate NetFrameArena and invalidate sibling snapshot frame refs"
        );
        c.restore(snap_b).unwrap();
        assert_eq!(
            c.get_net_frame(frame_b),
            Some(b"branch-b-payload".as_slice())
        );
    }

    #[test]
    fn restore_reverts_memory_parachute_internal_state() {
        let seed = Seed64(7171);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut c = SimCluster::new(seed, nodes, quiet_chaos(), 0).unwrap();
        c.set_memory_budget_bytes(Some(1024));
        c.set_memory_parachute(Some(MemoryParachute::new(4096, None)));

        let (snap_before, _) = c.snapshot(None).unwrap();
        assert!(!c.is_parachute_deployed());
        assert!(c.last_emergency_repro_json().is_none());

        // Trigger Tier3Red directly to deploy the parachute.
        let tier = c.check_memory_pressure(1024, None);
        assert_eq!(tier, SurvivalTier::Tier3Red);
        assert!(c.is_parachute_deployed());
        assert!(c.last_emergency_repro_json().is_some());
        assert!(!c.memory_parachute.as_ref().unwrap().is_armed());

        // Rollback must revert both cluster flag and MemoryParachute internal state.
        c.restore(snap_before).unwrap();
        assert!(!c.is_parachute_deployed());
        assert!(!c.memory_parachute.as_ref().unwrap().is_deployed());
        assert!(c.memory_parachute.as_ref().unwrap().is_armed());
        assert!(c.last_emergency_repro_json().is_none());

        // A subsequent Tier3Red after rollback must deploy cleanly again.
        let tier2 = c.check_memory_pressure(1024, None);
        assert_eq!(tier2, SurvivalTier::Tier3Red);
        assert!(c.is_parachute_deployed());
        assert!(c.last_emergency_repro_json().is_some());
    }

    #[test]
    fn unsorted_replay_fault_tape_is_stably_sorted_on_enter() {
        let seed = Seed64(9292);
        let unsorted = vec![
            ScheduledFault {
                trigger_step: 5,
                deliver_at: SimTimeNs::from_ms(50),
                target: NodeId(1),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(12),
                target: NodeId(0),
                op: FaultOp::PartitionNode { isolated: true },
            },
            ScheduledFault {
                trigger_step: 1,
                deliver_at: SimTimeNs::from_ms(12),
                target: NodeId(1),
                op: FaultOp::PartitionNode { isolated: false },
            },
        ];

        // 1. Entering Replay via with_fault_mode must stably sort by (trigger_step, deliver_at).
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut c = SimCluster::with_fault_mode(
            seed,
            nodes,
            quiet_chaos(),
            0,
            FaultTapeMode::Replay(unsorted.clone()),
        )
        .unwrap();
        if let FaultTapeMode::Replay(ref tape) = c.fault_mode {
            assert_eq!(tape[0].trigger_step, 1);
            assert_eq!(
                tape[0].target,
                NodeId(0),
                "stable sort must preserve equal-key order"
            );
            assert_eq!(tape[1].trigger_step, 1);
            assert_eq!(tape[1].target, NodeId(1));
            assert_eq!(tape[2].trigger_step, 5);
        } else {
            panic!("expected Replay mode");
        }

        // Step 1 must enqueue the step-1 faults immediately rather than waiting for step 5.
        assert!(c.step_once().unwrap());
        assert!(c.step_once().unwrap());
        assert_eq!(
            c.replay_cursor, 2,
            "both step-1 faults must be consumed by step 2, not blocked behind step 5"
        );

        // 2. Entering Replay via set_fault_mode must also stably sort.
        c.set_fault_mode(FaultTapeMode::Replay(unsorted));
        if let FaultTapeMode::Replay(ref tape) = c.fault_mode {
            assert_eq!(tape[0].trigger_step, 1);
            assert_eq!(tape[0].target, NodeId(0));
            assert_eq!(tape[1].trigger_step, 1);
            assert_eq!(tape[1].target, NodeId(1));
            assert_eq!(tape[2].trigger_step, 5);
        } else {
            panic!("expected Replay mode");
        }
    }

    #[test]
    fn restore_reclaims_unreferenced_net_frame_arena_tail_and_clears_survival_pressure() {
        let seed = Seed64(515);
        let mut c = SimCluster::new(
            seed,
            vec![MockNode::new(NodeId(0), seed, 1)],
            quiet_chaos(),
            0,
        )
        .unwrap();
        let (s0, _) = c.snapshot(None).unwrap();
        c.set_memory_budget_bytes(Some(4096));
        let payload = vec![0xAAu8; 2048];
        for _ in 0..4 {
            assert!(c.net_frames.push(&payload).is_some());
        }
        assert!(c.net_frames.len_bytes() > 4096);

        // Restoring to `s0` when no other snapshot references the branch's frames must reclaim them.
        c.restore(s0).unwrap();
        assert_eq!(c.net_frames.len_bytes(), 0);
        assert_eq!(
            c.evaluate_survival_now(),
            SurvivalTier::Tier0Green,
            "reclaiming unreferenced NetFrameArena tail must restore Tier0Green"
        );
    }

    #[test]
    fn assertion_matrix_tracks_all_five_states_and_merges_monotonically() {
        let mut a = AssertionMatrix::default();
        a.record_always("inv_clean", true);
        a.record_always("inv_broken", true);
        a.record_sometimes("rare_path", false);
        a.require_sometimes(&["vacuous_req"]);

        let mut b = AssertionMatrix::default();
        b.record_always("inv_clean", true);
        b.record_always("inv_broken", false);
        b.record_sometimes("rare_path", true);
        b.record_unreachable("impossible");

        a.merge(&b);
        assert_eq!(a.entries["inv_clean"].status, AssertionStatus::AlwaysPassed);
        assert_eq!(a.entries["inv_clean"].pass_count, 2);
        assert_eq!(
            a.entries["inv_broken"].status,
            AssertionStatus::AlwaysFailed
        );
        assert_eq!(a.entries["inv_broken"].pass_count, 1);
        assert_eq!(a.entries["inv_broken"].fail_count, 1);
        assert_eq!(
            a.entries["rare_path"].status,
            AssertionStatus::SometimesReached
        );
        assert_eq!(
            a.entries["vacuous_req"].status,
            AssertionStatus::SometimesUnreached
        );
        assert_eq!(
            a.entries["impossible"].status,
            AssertionStatus::UnreachableHit
        );
        assert_eq!(a.counts_by_status(), (1, 1, 1, 1, 1));

        // Cross-kind ID collisions must never downgrade higher-severity states or falsely fail AlwaysPassed.
        let mut c = AssertionMatrix::default();
        c.record_always("shared_fail", false);
        c.record_sometimes("shared_fail", true);
        assert_eq!(
            c.entries["shared_fail"].status,
            AssertionStatus::AlwaysFailed
        );

        c.record_unreachable("shared_unreach");
        c.record_always("shared_unreach", true);
        c.record_sometimes("shared_unreach", true);
        assert_eq!(
            c.entries["shared_unreach"].status,
            AssertionStatus::UnreachableHit
        );

        let mut d1 = AssertionMatrix::default();
        d1.record_always("shared_pass", true);
        let mut d2 = AssertionMatrix::default();
        d2.record_sometimes("shared_pass", false);
        d1.merge(&d2);
        assert_eq!(
            d1.entries["shared_pass"].status,
            AssertionStatus::AlwaysPassed
        );
    }

    #[test]
    fn b9_trace_chunk_handles_recording_toggle_and_external_clear_across_branches() {
        let seed = Seed64(909);
        let nodes = vec![
            MockNode::new(NodeId(0), seed, 1),
            MockNode::new(NodeId(1), seed, 2),
        ];
        let mut c = SimCluster::new(seed, nodes, quiet_chaos(), 0).unwrap();
        c.enable_trace_recording(true);
        for _ in 0..5 {
            c.step_once().unwrap();
        }
        let expected_prefix = c.trace_entries.clone();
        let (s1, _) = c.snapshot(None).unwrap();

        // Toggle recording off, take s2, toggle back on, run sibling, and restore s2.
        c.enable_trace_recording(false);
        let (s2, _) = c.snapshot(Some(s1)).unwrap();
        c.enable_trace_recording(true);
        for _ in 0..3 {
            c.step_once().unwrap();
        }
        let (s_branch, _) = c.snapshot(Some(s2)).unwrap();
        c.restore(s2).unwrap();
        assert_eq!(c.trace_entries, expected_prefix);

        // External clear followed by new steps + snapshot must rebuild a clean root chunk.
        c.trace_entries.clear();
        c.trace_entries_v2.clear();
        c.step_once().unwrap();
        let cleared_entries = c.trace_entries.clone();
        let (s_cleared, _) = c.snapshot(None).unwrap();

        c.restore(s_branch).unwrap();
        assert!(c.trace_entries.len() > expected_prefix.len());
        c.restore(s_cleared).unwrap();
        assert_eq!(c.trace_entries, cleared_entries);
    }
}
