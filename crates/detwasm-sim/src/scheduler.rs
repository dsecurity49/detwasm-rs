#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Discrete-event queue entries, node lifecycle states, and deterministic schedulers.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use detwasm_types::{
    CrashReason, DetRng, DetRngState, IncarnationId, NodeId, Seed64, SeqId, SimTimeNs,
};
use serde::{Deserialize, Serialize};

use crate::NetMessage;

fn default_crash_reason() -> CrashReason {
    CrashReason::InjectedPowerLoss
}

/// Discrete event payload scheduled in [`crate::SimCluster`].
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
        /// Classification of what caused this crash.
        #[serde(default = "default_crash_reason")]
        reason: CrashReason,
    },
    /// Reboot a previously crashed node with an incremented [`IncarnationId`].
    RestartNode,
    /// Isolate or heal the target node in the partition matrix.
    PartitionNode {
        /// `true` to isolate; `false` to heal.
        isolated: bool,
    },
}

impl EventKind {
    /// Returns `true` if this event can meaningfully execute when its target node is in
    /// `lifecycle` (e.g. `RestartNode` is only eligible while `Crashed`, `PartitionNode`
    /// is always eligible, and actor callbacks require `Running`).
    pub fn is_eligible(&self, lifecycle: NodeLifecycle) -> bool {
        match self {
            Self::RestartNode => lifecycle == NodeLifecycle::Crashed,
            Self::PartitionNode { .. } => true,
            Self::Tick
            | Self::DeliverMsg(_)
            | Self::ClientWrite { .. }
            | Self::CrashNode { .. } => lifecycle == NodeLifecycle::Running,
        }
    }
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

/// Event scheduling strategy used by [`crate::SimCluster`].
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
    /// Partial Order Sampling (POS, Yuan et al., OOPSLA '18).
    ///
    /// Assigns a persistent random priority to each pending event and reassigns fresh priorities
    /// ONLY to remaining events that conflict with the dispatched event (same target node or
    /// global topology/crash op), avoiding exponential chain bias on asymmetric races.
    Pos {
        /// Concurrent event reordering window in virtual milliseconds.
        window_ms: u64,
    },
    /// Single-pass conflict-aware sleep-set scheduler inspired by DPOR.
    ///
    /// Maintains a conflict-tracked sleep set aligned with [`events_conflict`] to collapse
    /// independent peer permutations within `window_ms` into a canonical order while waking
    /// any slept event that conflicts with a dispatched event (single-pass, non-backtracking).
    Dpor {
        /// Concurrent event reordering window in virtual milliseconds.
        window_ms: u64,
    },
    /// Coyote-style Tabular Q-Learning Bandit Scheduler (Mukherjee et al., OOPSLA '20).
    ///
    /// Keys Q-values on a compact abstract state `(lifecycle_mask, edge_bucket, fault_phase)`
    /// and rewards actions that discover new Wasm coverage edges or happens-before transitions.
    Ql {
        /// Concurrent event reordering window in virtual milliseconds.
        window_ms: u64,
    },
}

/// Returns `true` if two discrete events potentially conflict (non-commuting) in a distributed
/// protocol execution (same target node, message causality, or cluster-wide topology/crash op).
#[inline]
pub fn events_conflict(a: &ScheduledEvent, b: &ScheduledEvent) -> bool {
    if a.target == b.target {
        return true;
    }
    if matches!(
        a.kind,
        EventKind::PartitionNode { .. } | EventKind::CrashNode { .. } | EventKind::RestartNode
    ) || matches!(
        b.kind,
        EventKind::PartitionNode { .. } | EventKind::CrashNode { .. } | EventKind::RestartNode
    ) {
        return true;
    }
    if let EventKind::DeliverMsg(ref m) = a.kind
        && m.src == b.target
    {
        return true;
    }
    if let EventKind::DeliverMsg(ref m) = b.kind
        && m.src == a.target
    {
        return true;
    }
    false
}

/// Deterministic ASPLOS '25 Uniform Random Walk (URW) scheduler state (snapshotted for CoW rewind).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct UrwState {
    remaining_per_node: Vec<u64>,
    rng_state: DetRngState,
}

impl Default for UrwState {
    fn default() -> Self {
        Self::new(Seed64(1), 1, 200)
    }
}

impl UrwState {
    pub(crate) fn new(seed: Seed64, num_nodes: usize, horizon_per_node: u64) -> Self {
        let rng = seed.derive_stream_v2(b"sched:urw", &[]);
        Self {
            remaining_per_node: vec![horizon_per_node.max(16); num_nodes.max(1)],
            rng_state: rng.snapshot(),
        }
    }

    pub(crate) fn pick_index(
        &mut self,
        candidates: &[ScheduledEvent],
        lifecycle: &[NodeLifecycle],
    ) -> usize {
        if candidates.len() <= 1 {
            return 0;
        }
        let mut per_node: BTreeMap<u32, usize> = BTreeMap::new();
        for (i, c) in candidates.iter().enumerate() {
            let lc = lifecycle
                .get(c.target.0 as usize)
                .copied()
                .unwrap_or(NodeLifecycle::Running);
            if c.kind.is_eligible(lc) {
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
        let mut r = rng.gen_range_u64(0, total_weight - 1);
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

    pub(crate) fn on_step(&mut self, node: NodeId) {
        if let Some(rem) = self.remaining_per_node.get_mut(node.0 as usize) {
            *rem = rem.saturating_sub(1).max(1);
        }
    }
}

/// Deterministic PCTCP priority-chain scheduler state (snapshotted for CoW rewind).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PctcpState {
    depth: usize,
    chain_priorities: Vec<u32>,
    pub(crate) change_points: Vec<u64>,
    next_drop_idx: usize,
    /// Consecutive steps each node had an eligible waiting event deferred in favor of another node.
    /// Prevents indefinite starvation of low-priority chains while preserving PCTCP priority inversions.
    #[serde(default)]
    tick_ages: Vec<u32>,
    /// Epoch-frozen causal frontier sequence watermark (events with `seq_id <= watermark` belong
    /// to the active epoch and take precedence over newly re-armed ticks from the same node).
    #[serde(default)]
    pub(crate) epoch_watermark_seq: u64,
}

/// Number of deferred dispatches before a waiting node's effective priority rises by 1 level.
const PCTCP_AGING_DIVISOR: u32 = 4;

impl PctcpState {
    pub(crate) fn new(seed: Seed64, num_nodes: usize, depth: usize, horizon_steps: u64) -> Self {
        Self::new_at_step(seed, num_nodes, depth, 0, horizon_steps)
    }

    pub(crate) fn new_at_step(
        seed: Seed64,
        num_nodes: usize,
        depth: usize,
        base_step: u64,
        horizon_steps: u64,
    ) -> Self {
        let mut rng = seed.derive_stream_v2(b"sched:pctcp", &[]);
        let n = num_nodes.max(1);
        let d = depth.max(1);
        let mut prios: Vec<u32> = (0..n).map(|i| (d + i) as u32).collect();
        for i in (1..prios.len()).rev() {
            let j = rng.gen_range_u64(0, i as u64) as usize;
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
            tick_ages: vec![0; n],
            epoch_watermark_seq: 0,
        }
    }

    pub(crate) fn priority_of(&self, node: NodeId) -> u32 {
        self.chain_priorities
            .get(node.0 as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Priority boosted by waiting age (bounded to `depth + n` so priorities stay calibrated).
    pub(crate) fn effective_priority(&self, node: NodeId) -> u32 {
        let base = self.priority_of(node);
        let age = self.tick_ages.get(node.0 as usize).copied().unwrap_or(0);
        let max_boost = (self.depth.saturating_add(self.chain_priorities.len())) as u32;
        base.saturating_add((age / PCTCP_AGING_DIVISOR).min(max_boost))
    }

    /// Increments wait age for every eligible candidate whose node was not chosen, and resets the
    /// chosen node's wait age back to `0`.
    pub(crate) fn note_dispatch(
        &mut self,
        chosen_node: NodeId,
        deferred_candidates: &[ScheduledEvent],
        lifecycle: &[NodeLifecycle],
    ) {
        let need_len = self.chain_priorities.len().max(lifecycle.len());
        if self.tick_ages.len() < need_len {
            self.tick_ages.resize(need_len, 0);
        }
        let mut seen = vec![false; self.tick_ages.len()];
        for c in deferred_candidates {
            let idx = c.target.0 as usize;
            if idx >= self.tick_ages.len() || c.target == chosen_node || seen[idx] {
                continue;
            }
            let lc = lifecycle
                .get(idx)
                .copied()
                .unwrap_or(NodeLifecycle::Running);
            if c.kind.is_eligible(lc) {
                self.tick_ages[idx] = self.tick_ages[idx].saturating_add(1);
                seen[idx] = true;
            }
        }
        if let Some(slot) = self.tick_ages.get_mut(chosen_node.0 as usize) {
            *slot = 0;
        }
    }

    pub(crate) fn on_step(&mut self, step: u64, active_node: NodeId) {
        if self.next_drop_idx < self.change_points.len()
            && step >= self.change_points[self.next_drop_idx]
        {
            // Under highest-priority-wins (`key > best_key`), each chronological priority-drop
            // point assigns a strictly decreasing priority below all initial priorities (`d..d+n`):
            // `d - 1, d - 2, ..., 1` (Burckhardt et al. PCT invariant).
            let new_prio = self
                .depth
                .saturating_sub(1)
                .saturating_sub(self.next_drop_idx) as u32;
            if let Some(slot) = self.chain_priorities.get_mut(active_node.0 as usize) {
                *slot = new_prio;
            }
            self.next_drop_idx += 1;
        }
    }
}

/// Deterministic OOPSLA '18 Partial Order Sampling (POS) scheduler state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct PosState {
    /// Persistent random priority assigned to each pending event's `seq_id`.
    priorities: BTreeMap<u64, u64>,
    /// Consecutive steps each eligible waiting event has been deferred in the active window.
    #[serde(default)]
    defer_ages: BTreeMap<u64, u32>,
    rng_state: DetRngState,
}

/// Number of consecutive deferrals after which a waiting POS event is boosted to prevent
/// sliding-window starvation while preserving polynomial race sampling on asymmetric chains.
const POS_STARVATION_LIMIT: u32 = 24;

impl Default for PosState {
    fn default() -> Self {
        Self::new(Seed64(1))
    }
}

impl PosState {
    pub(crate) fn new(seed: Seed64) -> Self {
        let rng = seed.derive_stream_v2(b"sched:pos", &[]);
        Self {
            priorities: BTreeMap::new(),
            defer_ages: BTreeMap::new(),
            rng_state: rng.snapshot(),
        }
    }

    pub(crate) fn pick_index(
        &mut self,
        candidates: &[ScheduledEvent],
        lifecycle: &[NodeLifecycle],
    ) -> usize {
        if candidates.len() <= 1 {
            if let Some(c) = candidates.first() {
                self.priorities.remove(&c.seq_id.0);
                self.defer_ages.remove(&c.seq_id.0);
            }
            return 0;
        }
        let mut rng = DetRng::restore(&self.rng_state);
        // Ensure every candidate in the active window has a persistent priority.
        for c in candidates {
            self.priorities
                .entry(c.seq_id.0)
                .or_insert_with(|| rng.next_u64());
        }
        let mut best_idx = 0usize;
        let mut best_key = (
            false,
            false,
            0u64,
            std::cmp::Reverse(SimTimeNs(u64::MAX)),
            std::cmp::Reverse(SeqId(u64::MAX)),
        );
        for (i, c) in candidates.iter().enumerate() {
            let lc = lifecycle
                .get(c.target.0 as usize)
                .copied()
                .unwrap_or(NodeLifecycle::Running);
            let eligible = c.kind.is_eligible(lc);
            let age = self.defer_ages.get(&c.seq_id.0).copied().unwrap_or(0);
            let starving = eligible && age >= POS_STARVATION_LIMIT;
            let prio = self.priorities.get(&c.seq_id.0).copied().unwrap_or(0);
            let key = (
                eligible,
                starving,
                prio,
                std::cmp::Reverse(c.deliver_at),
                std::cmp::Reverse(c.seq_id),
            );
            if i == 0 || key > best_key {
                best_key = key;
                best_idx = i;
            }
        }
        let chosen = &candidates[best_idx];
        self.priorities.remove(&chosen.seq_id.0);
        self.defer_ages.remove(&chosen.seq_id.0);
        // POS key invariant: reassign fresh priorities ONLY to remaining events conflicting with `chosen`.
        for (i, c) in candidates.iter().enumerate() {
            if i != best_idx {
                if events_conflict(chosen, c) {
                    self.priorities.insert(c.seq_id.0, rng.next_u64());
                }
                let lc = lifecycle
                    .get(c.target.0 as usize)
                    .copied()
                    .unwrap_or(NodeLifecycle::Running);
                if c.kind.is_eligible(lc) {
                    let age = self.defer_ages.entry(c.seq_id.0).or_insert(0);
                    *age = age.saturating_add(1);
                }
            }
        }
        // Bound map memory if events were dropped/pruned externally.
        if self.priorities.len() > 4096 {
            let live_seqs: std::collections::BTreeSet<u64> =
                candidates.iter().map(|c| c.seq_id.0).collect();
            self.priorities.retain(|k, _| live_seqs.contains(k));
            self.defer_ages.retain(|k, _| live_seqs.contains(k));
        }
        self.rng_state = rng.snapshot();
        best_idx
    }
}

/// Sufficient conflict key for an event stored in [`DporState::sleep_set`].
///
/// Captures every attribute inspected by [`events_conflict`] (`target`, `kind_tag`, and optional
/// `msg_src` for `DeliverMsg`), guaranteeing the sleep-set wake check matches [`events_conflict`]
/// identically.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct SleptEventKey {
    target: u32,
    kind_tag: u8,
    msg_src: Option<u32>,
}

impl SleptEventKey {
    #[inline]
    fn from_event(ev: &ScheduledEvent) -> Self {
        let (kind_tag, msg_src) = match &ev.kind {
            EventKind::Tick => (0, None),
            EventKind::DeliverMsg(m) => (1, Some(m.src.0)),
            EventKind::ClientWrite { .. } => (2, None),
            EventKind::CrashNode { .. } => (3, None),
            EventKind::RestartNode => (4, None),
            EventKind::PartitionNode { .. } => (5, None),
        };
        Self {
            target: ev.target.0,
            kind_tag,
            msg_src,
        }
    }

    #[inline]
    fn to_probe_event(self) -> ScheduledEvent {
        let kind = match self.kind_tag {
            0 => EventKind::Tick,
            1 => EventKind::DeliverMsg(NetMessage {
                src: NodeId(self.msg_src.unwrap_or(0)),
                dst: NodeId(self.target),
                msg_type: 0,
                term: 0,
                key: 0,
                val: 0,
            }),
            2 => EventKind::ClientWrite { key: 0, val: 0 },
            3 => EventKind::CrashNode {
                restart_delay_ms: 0,
                reason: CrashReason::InjectedPowerLoss,
            },
            4 => EventKind::RestartNode,
            _ => EventKind::PartitionNode { isolated: false },
        };
        ScheduledEvent {
            deliver_at: SimTimeNs(0),
            seq_id: SeqId(0),
            target: NodeId(self.target),
            target_incarnation: None,
            kind,
        }
    }
}

/// Deterministic single-pass conflict-aware sleep-set scheduler state (non-backtracking).
///
/// Exploits event independence defined by [`events_conflict`] to sleep independent skipped peers
/// and collapse symmetric permutations into a canonical order, waking any slept entry that
/// conflicts with the dispatched event (plus a bounded deferral fairness guard).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct DporState {
    /// Sleep set of conflict keys deferred because an independent peer event was already chosen.
    #[serde(default)]
    sleep_set: std::collections::BTreeSet<SleptEventKey>,
    /// Per-node consecutive deferral counter so slept independent peers cannot starve forever.
    #[serde(default)]
    defer_counts: BTreeMap<u32, u32>,
    rng_state: DetRngState,
}

/// Maximum consecutive deferrals before a slept peer is forcefully woken.
const DPOR_MAX_DEFER: u32 = 4;

impl Default for DporState {
    fn default() -> Self {
        Self::new(Seed64(1))
    }
}

impl DporState {
    pub(crate) fn new(seed: Seed64) -> Self {
        let rng = seed.derive_stream_v2(b"sched:dpor", &[]);
        Self {
            sleep_set: std::collections::BTreeSet::new(),
            defer_counts: BTreeMap::new(),
            rng_state: rng.snapshot(),
        }
    }

    pub(crate) fn pick_index(
        &mut self,
        candidates: &[ScheduledEvent],
        lifecycle: &[NodeLifecycle],
    ) -> usize {
        if candidates.len() <= 1 {
            if let Some(c) = candidates.first() {
                self.defer_counts.remove(&c.target.0);
                self.sleep_set
                    .retain(|key| !events_conflict(c, &key.to_probe_event()));
            }
            return 0;
        }
        let mut rng = DetRng::restore(&self.rng_state);
        // Wake any slept node whose deferral count reached the fairness bound.
        self.sleep_set.retain(|key| {
            self.defer_counts.get(&key.target).copied().unwrap_or(0) < DPOR_MAX_DEFER
        });
        let mut awake_eligible = Vec::new();
        let mut starved_eligible = Vec::new();
        let mut all_eligible = Vec::new();
        for (i, c) in candidates.iter().enumerate() {
            let lc = lifecycle
                .get(c.target.0 as usize)
                .copied()
                .unwrap_or(NodeLifecycle::Running);
            if c.kind.is_eligible(lc) {
                all_eligible.push(i);
                let deferred = self.defer_counts.get(&c.target.0).copied().unwrap_or(0);
                if deferred >= DPOR_MAX_DEFER {
                    starved_eligible.push(i);
                }
                if !self.sleep_set.contains(&SleptEventKey::from_event(c)) {
                    awake_eligible.push(i);
                }
            }
        }
        let pool = if !starved_eligible.is_empty() {
            &starved_eligible
        } else if !awake_eligible.is_empty() {
            &awake_eligible
        } else {
            self.sleep_set.clear();
            &all_eligible
        };
        if pool.is_empty() {
            self.rng_state = rng.snapshot();
            return 0;
        }
        // Prefer events that conflict with at least one other pending candidate (exploring genuine
        // races rather than permuting independent local ticks across disjoint nodes).
        let mut conflicting = Vec::new();
        for &idx in pool {
            let ev = &candidates[idx];
            if candidates
                .iter()
                .enumerate()
                .any(|(j, other)| j != idx && events_conflict(ev, other))
            {
                conflicting.push(idx);
            }
        }
        let chosen_idx = if !conflicting.is_empty() && starved_eligible.is_empty() {
            let pick = rng.gen_range_u64(0, (conflicting.len() - 1) as u64) as usize;
            conflicting[pick]
        } else {
            // All awake events are mutually independent (or fairness-woken) -> canonical lowest
            // `(node_id, seq_id)` collapses all k! independent permutations into 1 canonical order.
            *pool
                .iter()
                .min_by_key(|&&i| (candidates[i].target.0, candidates[i].seq_id))
                .unwrap()
        };

        let chosen = &candidates[chosen_idx];
        self.defer_counts.remove(&chosen.target.0);

        // Update deferral counts for every other eligible node left waiting in the window.
        let mut bumped_nodes = std::collections::BTreeSet::new();
        for &idx in &all_eligible {
            let node_id = candidates[idx].target.0;
            if node_id != chosen.target.0 && bumped_nodes.insert(node_id) {
                let cnt = self.defer_counts.entry(node_id).or_insert(0);
                *cnt = cnt.saturating_add(1);
            }
        }

        // Strictly align wake condition with `events_conflict`: wake any slept entry that
        // conflicts with `chosen`, then sleep independent siblings skipped in this step.
        self.sleep_set
            .retain(|key| !events_conflict(chosen, &key.to_probe_event()));
        for &idx in pool {
            if idx != chosen_idx && !events_conflict(chosen, &candidates[idx]) {
                let node_id = candidates[idx].target.0;
                if self.defer_counts.get(&node_id).copied().unwrap_or(0) < DPOR_MAX_DEFER {
                    self.sleep_set
                        .insert(SleptEventKey::from_event(&candidates[idx]));
                }
            }
        }
        if self.sleep_set.len() > 256 {
            self.sleep_set.clear();
        }
        self.rng_state = rng.snapshot();
        chosen_idx
    }
}

/// Deterministic Coyote-style Tabular Q-Learning Bandit scheduler state (OOPSLA '20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct QlState {
    /// Fixed-point Q-table (`q_value * 1000`) keyed by `(state_bucket, action_key)`.
    /// Bounded to `MAX_QL_ENTRIES` so state space never explodes.
    q_table: BTreeMap<(u64, u64), i64>,
    last_state_action: Option<(u64, u64)>,
    /// Per-node consecutive skip counter enforcing a strict starvation bound under greedy selection.
    #[serde(default)]
    defer_counts: BTreeMap<u32, u32>,
    rng_state: DetRngState,
}

const MAX_QL_ENTRIES: usize = 8192;
/// Discount factor `gamma = 0.9` in fixed-point rational form for Bellman Q-updates.
const QL_GAMMA_NUM: i64 = 9;
const QL_GAMMA_DEN: i64 = 10;
/// Maximum consecutive skips before a waiting eligible node is forcefully dispatched.
const QL_MAX_CONSECUTIVE_SKIPS: u32 = 16;

impl Default for QlState {
    fn default() -> Self {
        Self::new(Seed64(1))
    }
}

impl QlState {
    pub(crate) fn new(seed: Seed64) -> Self {
        let rng = seed.derive_stream_v2(b"sched:ql", &[]);
        Self {
            q_table: BTreeMap::new(),
            last_state_action: None,
            defer_counts: BTreeMap::new(),
            rng_state: rng.snapshot(),
        }
    }

    /// Exports a snapshot of the learned Q-table for persistence across runs.
    pub(crate) fn export_q_table(&self) -> BTreeMap<(u64, u64), i64> {
        self.q_table.clone()
    }

    /// Imports learned Q-values from a prior run (respecting `MAX_QL_ENTRIES`).
    pub(crate) fn import_q_table(&mut self, table: &BTreeMap<(u64, u64), i64>) {
        for (&k, &v) in table {
            if self.q_table.len() >= MAX_QL_ENTRIES && !self.q_table.contains_key(&k) {
                break;
            }
            self.q_table.insert(k, v);
        }
    }

    /// Reseeds the exploration PRNG and clears per-episode cursors while preserving `q_table`.
    pub(crate) fn reseed_preserving_q_table(&mut self, seed: Seed64) {
        let rng = seed.derive_stream_v2(b"sched:ql", &[]);
        self.rng_state = rng.snapshot();
        self.last_state_action = None;
        self.defer_counts.clear();
    }

    #[inline]
    pub(crate) fn abstract_state(
        lifecycle: &[NodeLifecycle],
        edge_count: usize,
        fault_count: usize,
    ) -> u64 {
        let mut lc_mask = 0u64;
        for (i, lc) in lifecycle.iter().take(32).enumerate() {
            if *lc == NodeLifecycle::Running {
                lc_mask |= 1u64 << i;
            }
        }
        let edge_bucket = ((edge_count.min(65_535)) as u64) >> 4; // coarse 16-edge buckets
        let fault_phase = (fault_count.min(15)) as u64;
        (lc_mask << 20) | ((edge_bucket & 0xFFFF) << 4) | (fault_phase & 0xF)
    }

    #[inline]
    fn action_key(ev: &ScheduledEvent) -> u64 {
        let tag: u64 = match ev.kind {
            EventKind::Tick => 0,
            EventKind::DeliverMsg(_) => 1,
            EventKind::ClientWrite { .. } => 2,
            EventKind::CrashNode { .. } => 3,
            EventKind::RestartNode => 4,
            EventKind::PartitionNode { .. } => 5,
        };
        (u64::from(ev.target.0) << 8) | tag
    }

    pub(crate) fn pick_index(
        &mut self,
        candidates: &[ScheduledEvent],
        lifecycle: &[NodeLifecycle],
        edge_count: usize,
        fault_count: usize,
    ) -> usize {
        if candidates.len() <= 1 {
            // Single-candidate steps involve no scheduling choice; clear `last_state_action` so
            // subsequent reward observations are never misattributed to a stale earlier decision.
            self.last_state_action = None;
            if let Some(c) = candidates.first() {
                self.defer_counts.remove(&c.target.0);
            }
            return 0;
        }
        let state = Self::abstract_state(lifecycle, edge_count, fault_count);
        let mut rng = DetRng::restore(&self.rng_state);

        let eligible: Vec<usize> = candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                let lc = lifecycle
                    .get(c.target.0 as usize)
                    .copied()
                    .unwrap_or(NodeLifecycle::Running);
                c.kind.is_eligible(lc)
            })
            .map(|(i, _)| i)
            .collect();
        if eligible.is_empty() {
            self.last_state_action = None;
            self.rng_state = rng.snapshot();
            return 0;
        }

        // Starvation bound: force-dispatch any eligible node that has been skipped at least
        // `QL_MAX_CONSECUTIVE_SKIPS` consecutive times.
        let starved: Vec<usize> = eligible
            .iter()
            .copied()
            .filter(|&idx| {
                self.defer_counts
                    .get(&candidates[idx].target.0)
                    .copied()
                    .unwrap_or(0)
                    >= QL_MAX_CONSECUTIVE_SKIPS
            })
            .collect();

        let chosen_idx = if !starved.is_empty() {
            *starved
                .iter()
                .max_by_key(|&&idx| {
                    let node = candidates[idx].target.0;
                    let cnt = self.defer_counts.get(&node).copied().unwrap_or(0);
                    (
                        cnt,
                        std::cmp::Reverse(node),
                        std::cmp::Reverse(candidates[idx].seq_id),
                    )
                })
                .unwrap()
        } else if rng.chance_ppm(200_000) {
            // 20% epsilon exploration, 80% greedy Q-value exploitation.
            let pick = rng.gen_range_u64(0, (eligible.len() - 1) as u64) as usize;
            eligible[pick]
        } else {
            let mut best_q = i64::MIN;
            let mut best_ties: Vec<usize> = Vec::new();
            for &idx in &eligible {
                let q = self
                    .q_table
                    .get(&(state, Self::action_key(&candidates[idx])))
                    .copied()
                    .unwrap_or(0);
                if q > best_q {
                    best_q = q;
                    best_ties.clear();
                    best_ties.push(idx);
                } else if q == best_q {
                    best_ties.push(idx);
                }
            }
            let pick = rng.gen_range_u64(0, (best_ties.len() as u64).saturating_sub(1)) as usize;
            best_ties[pick]
        };

        let chosen_node = candidates[chosen_idx].target.0;
        self.defer_counts.remove(&chosen_node);
        let mut bumped = std::collections::BTreeSet::new();
        for &idx in &eligible {
            let node = candidates[idx].target.0;
            if node != chosen_node && bumped.insert(node) {
                let cnt = self.defer_counts.entry(node).or_insert(0);
                *cnt = cnt.saturating_add(1);
            }
        }

        self.last_state_action = Some((state, Self::action_key(&candidates[chosen_idx])));
        self.rng_state = rng.snapshot();
        chosen_idx
    }

    /// Updates the Q-table for the previously dispatched `(state, action)` using the tabular
    /// Bellman equation: `Q(s, a) <- Q(s, a) + alpha * (r + gamma * max_a' Q(s', a') - Q(s, a))`.
    pub(crate) fn observe_reward(
        &mut self,
        reward_milli: i64,
        next_lifecycle: &[NodeLifecycle],
        next_edge_count: usize,
        next_fault_count: usize,
    ) {
        let next_state = Self::abstract_state(next_lifecycle, next_edge_count, next_fault_count);
        self.observe_reward_in_state(reward_milli, next_state);
    }

    /// Clears any pending `(state, action)` pair when a step exits early without executing.
    pub(crate) fn clear_last_action(&mut self) {
        self.last_state_action = None;
    }

    pub(crate) fn observe_reward_in_state(&mut self, reward_milli: i64, next_state: u64) {
        let Some(sa) = self.last_state_action.take() else {
            return;
        };
        let max_next_q = self
            .q_table
            .range((next_state, 0)..=(next_state, u64::MAX))
            .map(|(_, &q)| q)
            .max()
            .unwrap_or(0);
        let discounted_next = (max_next_q.saturating_mul(QL_GAMMA_NUM)) / QL_GAMMA_DEN;
        let target = reward_milli.saturating_add(discounted_next);
        if self.q_table.len() >= MAX_QL_ENTRIES && !self.q_table.contains_key(&sa) {
            // Evict the lowest-value entry after computing the Bellman backup so evicting
            // a `next_state` entry cannot zero `max_next_q` for this transition.
            if let Some((&victim, _)) = self.q_table.iter().min_by_key(|&(&k, &v)| (v, k)) {
                self.q_table.remove(&victim);
            }
        }
        let entry = self.q_table.entry(sa).or_insert(0);
        // Fixed-point TD update (alpha = 0.25, gamma = 0.9):
        // Q(s, a) <- Q(s, a) + (r + gamma * max_a' Q(s', a') - Q(s, a)) / 4
        *entry = entry.saturating_add(target.saturating_sub(*entry) / 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Verifies the OOPSLA '18 POS headline property: on an asymmetric race where a 12-step
    /// chain on node 0 races against a single event on node 1, uniform random picks node 1
    /// last with exponential probability `1 / 2^12 = 1 / 4096` (~0.024%), whereas POS keeps
    /// node 1's priority frozen across node 0's local steps and hits the rare ordering with
    /// polynomial probability `1 / (12 + 1) = 1 / 13` (~7.69%) — a `315x` theoretical speedup!
    #[test]
    fn pos_beats_uniform_random_by_at_least_100x_on_asymmetric_race() {
        const CHAIN_LEN: usize = 12; // Uniform: 1/4096 (~0.49 hits in 2000); POS: 1/13 (~154 hits in 2000)
        const TRIALS: u64 = 2_000;

        let mut pos_hits = 0u64;
        let mut uniform_hits = 0u64;

        for trial in 0..TRIALS {
            // --- POS trial ---
            let mut pos = PosState::new(Seed64(10_000 + trial));
            let lifecycle = [NodeLifecycle::Running, NodeLifecycle::Running];
            let mut next_seq = 1u64;
            let mut n0_done = 0usize;
            let mut n1_done = false;
            let mut pending = vec![
                ScheduledEvent {
                    deliver_at: SimTimeNs(10),
                    seq_id: SeqId(next_seq),
                    target: NodeId(0),
                    target_incarnation: None,
                    kind: EventKind::Tick,
                },
                ScheduledEvent {
                    deliver_at: SimTimeNs(10),
                    seq_id: SeqId(next_seq + 1),
                    target: NodeId(1),
                    target_incarnation: None,
                    kind: EventKind::Tick,
                },
            ];
            next_seq += 2;
            while !pending.is_empty() {
                let idx = pos.pick_index(&pending, &lifecycle);
                let ev = pending.swap_remove(idx);
                if ev.target == NodeId(0) {
                    n0_done += 1;
                    if n0_done < CHAIN_LEN {
                        pending.push(ScheduledEvent {
                            deliver_at: SimTimeNs(10),
                            seq_id: SeqId(next_seq),
                            target: NodeId(0),
                            target_incarnation: None,
                            kind: EventKind::Tick,
                        });
                        next_seq += 1;
                    }
                } else {
                    if n0_done == CHAIN_LEN {
                        pos_hits += 1;
                    }
                    n1_done = true;
                }
            }
            assert!(n1_done);

            // --- Uniform random trial ---
            let mut rng = Seed64(20_000 + trial).derive_net_rng();
            let mut u_n0 = 0usize;
            let mut u_n1 = false;
            while !u_n1 {
                if u_n0 == CHAIN_LEN {
                    uniform_hits += 1;
                    u_n1 = true;
                } else if rng.gen_range_u64(0, 1) == 0 {
                    u_n0 += 1;
                } else {
                    u_n1 = true;
                }
            }
        }

        // Expected POS hits: ~154/2000 (7.69%); expected Uniform hits: ~0.49/2000 (0 or 1).
        assert!(
            pos_hits >= 100,
            "POS hit rare asymmetric race only {pos_hits}/{TRIALS} times (expected ~154)"
        );
        assert!(
            pos_hits >= uniform_hits.saturating_mul(100).max(100),
            "POS ({pos_hits}) did not beat uniform random ({uniform_hits}) by >= 100x"
        );
    }

    #[test]
    fn dpor_collapses_independent_events_and_ql_learns_reward() {
        let mut dpor = DporState::new(Seed64(7));
        let lc = [NodeLifecycle::Running; 3];
        let cands = vec![
            ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(10),
                target: NodeId(2),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
            ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(5),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
        ];
        // Independent events across disjoint nodes collapse canonically to lowest node_id (Node 0).
        assert_eq!(dpor.pick_index(&cands, &lc), 1);

        let mut ql = QlState::new(Seed64(9));
        let idx = ql.pick_index(&cands, &lc, 10, 0);
        let rewarded_action = QlState::action_key(&cands[idx]);
        ql.observe_reward(4_000, &lc, 10, 0);
        let state = QlState::abstract_state(&lc, 10, 0);
        assert_eq!(ql.q_table.get(&(state, rewarded_action)), Some(&1_000));
    }

    #[test]
    fn dpor_wakes_slept_independent_peers_without_permanent_starvation() {
        let mut dpor = DporState::new(Seed64(42));
        let lc = [NodeLifecycle::Running; 2];
        let mut seq = 1u64;
        let mut n0_steps = 0usize;
        let mut n1_steps = 0usize;
        let mut pending = vec![
            ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(seq),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
            ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(seq + 1),
                target: NodeId(1),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
        ];
        seq += 2;
        for _ in 0..20 {
            let idx = dpor.pick_index(&pending, &lc);
            let ev = pending.swap_remove(idx);
            if ev.target == NodeId(0) {
                n0_steps += 1;
            } else {
                n1_steps += 1;
            }
            // Re-arm self-tick immediately like a live cluster.
            pending.push(ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(seq),
                target: ev.target,
                target_incarnation: None,
                kind: EventKind::Tick,
            });
            seq += 1;
        }
        assert!(
            n0_steps > 0 && n1_steps > 0,
            "DPOR must not permanently starve independent peer ticks (n0={n0_steps}, n1={n1_steps})"
        );
    }

    #[test]
    fn pos_bounds_sliding_window_starvation_for_low_priority_event() {
        let mut pos = PosState::new(Seed64(77));
        let lc = [NodeLifecycle::Running; 2];
        // Give seq 1 the lowest possible priority (`0`) while continually injecting high-priority peers.
        pos.priorities.insert(1, 0);
        let mut pending = vec![ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(1),
            target: NodeId(1),
            target_incarnation: None,
            kind: EventKind::Tick,
        }];
        let mut seq1_dispatched_at = None;
        for step in 0..40u64 {
            let new_seq = 2 + step;
            pos.priorities.insert(new_seq, u64::MAX - step);
            pending.push(ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(new_seq),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::Tick,
            });
            let idx = pos.pick_index(&pending, &lc);
            let ev = pending.swap_remove(idx);
            if ev.seq_id == SeqId(1) {
                seq1_dispatched_at = Some(step as usize);
                break;
            }
        }
        assert!(
            seq1_dispatched_at.is_some_and(|s| s <= POS_STARVATION_LIMIT as usize),
            "POS must dispatch low-priority waiting event within POS_STARVATION_LIMIT steps (got {seq1_dispatched_at:?})"
        );
    }

    #[test]
    fn pctcp_burckhardt_invariants_and_depth3_two_node_alternation() {
        let depth = 3usize;
        let num_nodes = 2usize;
        let mut saw_0_1_0 = false;
        let mut saw_1_0_1 = false;

        for seed in 1..=64u64 {
            let mut pct = PctcpState::new(Seed64(seed), num_nodes, depth, 20);
            // Invariant 1: initial priorities are a permutation of `[depth, depth + num_nodes)`.
            let mut init_prios = pct.chain_priorities.clone();
            init_prios.sort_unstable();
            assert_eq!(init_prios, vec![3, 4]);
            assert_eq!(pct.change_points.len(), depth - 1);
            assert!(pct.change_points[0] < pct.change_points[1]);

            // Simulate raw highest-priority-wins (NO tick aging) across the change points.
            let mut phases: Vec<u32> = Vec::new();
            let mut dropped_prios: Vec<u32> = Vec::new();
            let max_step = pct.change_points.last().copied().unwrap() + 3;
            for step in 0..=max_step {
                let winner = if pct.priority_of(NodeId(0)) >= pct.priority_of(NodeId(1)) {
                    NodeId(0)
                } else {
                    NodeId(1)
                };
                if phases.last().copied() != Some(winner.0) {
                    phases.push(winner.0);
                }
                let before_idx = pct.next_drop_idx;
                pct.on_step(step, winner);
                if pct.next_drop_idx > before_idx {
                    let assigned = pct.priority_of(winner);
                    // Invariant 2: every dropped priority is strictly below all initial priorities
                    // and strictly below all previously assigned drop priorities.
                    assert!(assigned < depth as u32);
                    if let Some(&prev) = dropped_prios.last() {
                        assert!(
                            assigned < prev,
                            "drop priorities must strictly decrease under max-priority-wins: {assigned} >= {prev}"
                        );
                    }
                    dropped_prios.push(assigned);
                }
            }
            assert_eq!(dropped_prios, vec![2, 1]);
            // Invariant 3: raw depth-3 two-node execution achieves full A -> B -> A alternation!
            assert_eq!(
                phases.len(),
                3,
                "seed {seed} failed raw depth-3 alternation: {phases:?}"
            );
            if phases == vec![0, 1, 0] {
                saw_0_1_0 = true;
            } else if phases == vec![1, 0, 1] {
                saw_1_0_1 = true;
            }
        }
        assert!(
            saw_0_1_0 && saw_1_0_1,
            "both A->B->A and B->A->B must occur"
        );
    }

    #[test]
    fn dpor_sleep_set_wake_aligns_strictly_with_events_conflict() {
        let mut dpor = DporState::new(Seed64(11));
        let lc = [NodeLifecycle::Running; 3];

        // Step 1: Node 0 Tick and DeliverMsg(src=1 -> target=2) are independent.
        // DPOR picks canonical lowest node (Node 0) and sleeps DeliverMsg(src=1 -> target=2).
        let msg_from_1_to_2 = ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(2),
            target: NodeId(2),
            target_incarnation: None,
            kind: EventKind::DeliverMsg(NetMessage {
                src: NodeId(1),
                dst: NodeId(2),
                msg_type: 1,
                term: 1,
                key: 0,
                val: 0,
            }),
        };
        let n0_tick = ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(1),
            target: NodeId(0),
            target_incarnation: None,
            kind: EventKind::Tick,
        };
        assert!(!events_conflict(&n0_tick, &msg_from_1_to_2));
        let chosen = dpor.pick_index(&[msg_from_1_to_2.clone(), n0_tick], &lc);
        assert_eq!(chosen, 1);
        assert!(
            dpor.sleep_set
                .contains(&SleptEventKey::from_event(&msg_from_1_to_2)),
            "independent DeliverMsg(src=1 -> target=2) should be in sleep_set"
        );

        // Step 2: Now Node 1 executes a Tick, which CONFLICTS with DeliverMsg(src=1 -> target=2)
        // per `events_conflict`. `pick_index` must wake DeliverMsg(src=1 -> target=2) immediately.
        let n1_tick = ScheduledEvent {
            deliver_at: SimTimeNs(20),
            seq_id: SeqId(3),
            target: NodeId(1),
            target_incarnation: None,
            kind: EventKind::Tick,
        };
        assert!(events_conflict(&n1_tick, &msg_from_1_to_2));
        let _ = dpor.pick_index(&[n1_tick], &lc);
        assert!(
            !dpor
                .sleep_set
                .contains(&SleptEventKey::from_event(&msg_from_1_to_2)),
            "DeliverMsg(src=1 -> target=2) must be woken when conflicting Node 1 event runs"
        );
    }

    #[test]
    fn ql_bellman_update_clears_single_candidate_and_bounds_starvation() {
        let lc = [NodeLifecycle::Running; 2];
        let mut ql = QlState::new(Seed64(55));

        let s0 = QlState::abstract_state(&lc, 0, 0);
        let s1 = QlState::abstract_state(&lc, 16, 0);
        assert_ne!(s0, s1);

        // Seed a high future Q-value in s1 so Bellman backup must propagate `gamma * max Q(s1, a')`.
        ql.q_table.insert((s1, 0), 2_000);
        let cands = vec![
            ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(1),
                target: NodeId(0),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
            ScheduledEvent {
                deliver_at: SimTimeNs(10),
                seq_id: SeqId(2),
                target: NodeId(1),
                target_incarnation: None,
                kind: EventKind::Tick,
            },
        ];
        let idx = ql.pick_index(&cands, &lc, 0, 0);
        let a0 = QlState::action_key(&cands[idx]);
        // Zero immediate reward, transitioning from s0 -> s1 where max Q(s1, .) = 2_000:
        // target = 0 + 0.9 * 2_000 = 1_800; alpha = 0.25 => Q(s0, a0) = 450.
        ql.observe_reward(0, &lc, 16, 0);
        assert_eq!(ql.q_table.get(&(s0, a0)), Some(&450));

        // Single-candidate pick must clear `last_state_action` so observe_reward is a no-op.
        let _ = ql.pick_index(&cands, &lc, 0, 0);
        assert!(ql.last_state_action.is_some());
        let _ = ql.pick_index(&cands[..1], &lc, 0, 0);
        assert!(ql.last_state_action.is_none());
        let table_before = ql.export_q_table();
        ql.observe_reward(9_000, &lc, 16, 0);
        assert_eq!(ql.export_q_table(), table_before);

        // Export / import preserves Q-table across runs.
        let mut ql2 = QlState::new(Seed64(999));
        ql2.import_q_table(&table_before);
        assert_eq!(ql2.q_table.get(&(s0, a0)), Some(&450));

        // Starvation bound: strongly favor Node 0 in Q-table and verify Node 1 is still dispatched
        // within `QL_MAX_CONSECUTIVE_SKIPS + 1` steps.
        let mut ql_starve = QlState::new(Seed64(7));
        let act0 = QlState::action_key(&cands[0]);
        let act1 = QlState::action_key(&cands[1]);
        ql_starve.q_table.insert((s0, act0), 100_000);
        ql_starve.q_table.insert((s0, act1), -100_000);
        let mut max_streak_without_n1 = 0u32;
        let mut streak = 0u32;
        let mut saw_n1 = false;
        for _ in 0..64 {
            let pick = ql_starve.pick_index(&cands, &lc, 0, 0);
            if cands[pick].target == NodeId(1) {
                saw_n1 = true;
                streak = 0;
            } else {
                streak += 1;
                max_streak_without_n1 = max_streak_without_n1.max(streak);
            }
        }
        assert!(saw_n1, "starvation bound must dispatch low-Q node 1");
        assert!(
            max_streak_without_n1 <= QL_MAX_CONSECUTIVE_SKIPS,
            "node 1 skipped {max_streak_without_n1} times (> {QL_MAX_CONSECUTIVE_SKIPS})"
        );
    }

    #[test]
    fn ql_action_key_does_not_collide_for_large_node_ids() {
        let ev_low = ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(1),
            target: NodeId(0),
            target_incarnation: None,
            kind: EventKind::Tick,
        };
        let ev_high = ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(2),
            target: NodeId(1 << 29),
            target_incarnation: None,
            kind: EventKind::Tick,
        };
        let ev_max = ScheduledEvent {
            deliver_at: SimTimeNs(10),
            seq_id: SeqId(3),
            target: NodeId(u32::MAX),
            target_incarnation: None,
            kind: EventKind::PartitionNode { isolated: true },
        };
        assert_ne!(QlState::action_key(&ev_low), QlState::action_key(&ev_high));
        assert_ne!(QlState::action_key(&ev_high), QlState::action_key(&ev_max));
        assert_eq!(QlState::action_key(&ev_high), (1u64 << 29) << 8);
    }

    #[test]
    fn pctcp_aging_is_bounded_and_ql_evicts_lowest_entry_at_capacity() {
        let mut pctcp = PctcpState::new(Seed64(7), 3, 2, 100);
        pctcp.tick_ages = vec![u32::MAX, 0, 0];
        let base0 = pctcp.priority_of(NodeId(0));
        assert_eq!(pctcp.effective_priority(NodeId(0)), base0 + 5);

        let mut ql = QlState::new(Seed64(8));
        for i in 0..MAX_QL_ENTRIES as u64 {
            ql.q_table.insert((i, 1), (i as i64) + 10);
        }
        ql.last_state_action = Some((999_999, 1));
        ql.observe_reward_in_state(5_000, 1);
        assert_eq!(ql.q_table.len(), MAX_QL_ENTRIES);
        assert!(
            !ql.q_table.contains_key(&(0, 1)),
            "lowest-Q entry must be evicted"
        );
        assert!(
            ql.q_table.contains_key(&(999_999, 1)),
            "new entry must be inserted"
        );
    }
}
