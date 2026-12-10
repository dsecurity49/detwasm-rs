#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Discrete-event queue entries, node lifecycle states, and deterministic schedulers.

use std::cmp::Ordering;
use std::collections::BTreeMap;

use detwasm_types::{DetRng, DetRngState, IncarnationId, NodeId, Seed64, SeqId, SimTimeNs};
use serde::{Deserialize, Serialize};

use crate::NetMessage;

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
        let rng = seed.derive_node_rng(NodeId(u32::MAX - 2), IncarnationId(0));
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
}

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

    pub(crate) fn priority_of(&self, node: NodeId) -> u32 {
        self.chain_priorities
            .get(node.0 as usize)
            .copied()
            .unwrap_or(0)
    }

    pub(crate) fn on_step(&mut self, step: u64, active_node: NodeId) {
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
