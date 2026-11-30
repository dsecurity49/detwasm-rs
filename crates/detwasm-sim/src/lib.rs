#![deny(clippy::disallowed_types)]

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};

use detwasm_snap::{NodeSnapshot, SnapshotStore};
use detwasm_types::{
    trace_kind, CrashReason, DetError, DetRng, DetRngState, IncarnationId, NodeId, PageHash,
    Seed64, SeqId, SimTimeNs, SnapshotId, StepOutcome, TraceEntry,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetMessage {
    pub src: NodeId,
    pub dst: NodeId,
    pub msg_type: i32,
    pub term: i32,
    pub key: i32,
    pub val: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRecord {
    pub sim_time_ns: SimTimeNs,
    pub seq_id: SeqId,
    pub node: NodeId,
    pub term: i32,
    pub key: i32,
    pub val: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub kind: String,
    pub sim_time_ns: SimTimeNs,
    pub seq_id: SeqId,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FaultOp {
    PartitionNode { isolated: bool },
    CrashNode { restart_delay_ms: u64 },
}

/// Recorded or replayed deterministic fault event used by `FaultShrinker`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledFault {
    pub trigger_step: u64,
    pub deliver_at: SimTimeNs,
    pub target: NodeId,
    pub op: FaultOp,
}

/// Controls whether chaos faults are sampled stochastically (`Record`) or replayed from a tape (`Replay`).
#[derive(Debug, Clone, Default)]
pub enum FaultTapeMode {
    #[default]
    Record,
    Replay(Vec<ScheduledFault>),
}

/// Antithesis-style reachability counters catching vacuous tests.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SometimesSummary {
    pub counts: BTreeMap<String, u64>,
}

impl SometimesSummary {
    pub fn hit(&mut self, name: &str) {
        *self.counts.entry(name.to_string()).or_insert(0) += 1;
    }

    pub fn merge(&mut self, other: &SometimesSummary) {
        for (k, &v) in &other.counts {
            *self.counts.entry(k.clone()).or_insert(0) += v;
        }
    }

    pub fn missing(&self, required: &[&str]) -> Vec<String> {
        required
            .iter()
            .filter(|&&k| self.counts.get(k).copied().unwrap_or(0) == 0)
            .map(|&s| s.to_string())
            .collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    Tick,
    DeliverMsg(NetMessage),
    ClientWrite { key: i32, val: i32 },
    CrashNode { restart_delay_ms: u64 },
    RestartNode,
    PartitionNode { isolated: bool },
}

/// Discrete event ordered strictly by `(deliver_at, seq_id)` in the min-heap.
/// `target_incarnation` fences out stale packets/timers after a node crash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduledEvent {
    pub deliver_at: SimTimeNs,
    pub seq_id: SeqId,
    pub target: NodeId,
    pub target_incarnation: Option<IncarnationId>,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeLifecycle {
    Running,
    Crashed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChaosConfig {
    pub drop_prob_ppm: u32,
    pub min_delay_ms: u64,
    pub max_delay_ms: u64,
    pub partition_prob_ppm: u32,
    pub crash_prob_ppm: u32,
    pub tick_interval_ms: u64,
    pub client_write_prob_ppm: u32,
    pub fuel_per_step: u64,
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
        }
    }
}

/// Dense N x N directed partition matrix (true = link open, false = blackholed).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PartitionMatrix {
    pub node_count: u32,
    pub open: Vec<bool>,
}

impl PartitionMatrix {
    pub fn all_open(node_count: u32) -> Self {
        Self {
            node_count,
            open: vec![true; (node_count * node_count) as usize],
        }
    }

    pub fn is_open(&self, src: NodeId, dst: NodeId) -> bool {
        self.open[(src.0 * self.node_count + dst.0) as usize]
    }

    pub fn set_isolated(&mut self, node: NodeId, isolated: bool) {
        let open = !isolated;
        for peer in 0..self.node_count {
            if peer == node.0 {
                continue;
            }
            self.open[(node.0 * self.node_count + peer) as usize] = open;
            self.open[(peer * self.node_count + node.0) as usize] = open;
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct HostOutbox {
    pub sent_msgs: Vec<NetMessage>,
    pub commits: Vec<(i32, i32, i32)>,
}

/// Deterministic guest actor interface decoupled from any specific Wasm runtime.
pub trait SimNode {
    fn node_id(&self) -> NodeId;
    fn incarnation(&self) -> IncarnationId;
    fn is_quiescent(&self) -> bool;

    fn call_init(&mut self, num_nodes: u32, bug_mode: i32) -> Result<StepOutcome, DetError>;
    fn call_tick(
        &mut self,
        now: SimTimeNs,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError>;
    fn call_msg(
        &mut self,
        now: SimTimeNs,
        msg: &NetMessage,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError>;
    fn call_client_write(
        &mut self,
        now: SimTimeNs,
        key: i32,
        val: i32,
        fuel: u64,
    ) -> Result<(StepOutcome, HostOutbox), DetError>;

    fn simulate_crash_and_restart(
        &mut self,
        next_inc: IncarnationId,
        new_rng: DetRng,
    ) -> Result<(), DetError>;

    fn capture_snapshot(&mut self) -> Result<(NodeSnapshot, usize), DetError>;
    fn restore_snapshot(&mut self, snap: &NodeSnapshot) -> Result<usize, DetError>;
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimStateSnapshot {
    pub now: SimTimeNs,
    pub steps_executed: u64,
    pub next_seq: u64,
    pub net_rng: DetRngState,
    pub fault_rng: DetRngState,
    pub matrix: PartitionMatrix,
    pub lifecycle: Vec<NodeLifecycle>,
    pub events: Vec<ScheduledEvent>,
    pub commits: Vec<CommitRecord>,
    pub highest_committed_term_by_key: BTreeMap<i32, (i32, NodeId, i32)>,
    pub next_client_val: i32,
    pub total_fuel: u64,
    pub recorded_faults: Vec<ScheduledFault>,
    pub replay_cursor: usize,
    pub sometimes: SometimesSummary,
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub seed: Seed64,
    pub steps: u64,
    pub sim_time_ns: SimTimeNs,
    pub total_fuel: u64,
    pub commits: Vec<CommitRecord>,
    pub violations: Vec<InvariantViolation>,
    pub recorded_faults: Vec<ScheduledFault>,
    pub sometimes: SometimesSummary,
    pub trace_entries: Vec<TraceEntry>,
    pub cluster_merkle_root: PageHash,
    pub trace_hash: PageHash,
}

/// Single-threaded discrete-event cluster simulator.
/// Keeps `fault_rng` isolated from `net_rng` and per-node RNGs so ddmin fault
/// removal does not perturb unrelated random draws.
pub struct SimCluster<N: SimNode> {
    pub seed: Seed64,
    pub chaos: ChaosConfig,
    pub now: SimTimeNs,
    pub steps_executed: u64,
    pub next_seq: u64,
    pub net_rng: DetRng,
    pub fault_rng: DetRng,
    pub matrix: PartitionMatrix,
    pub nodes: Vec<N>,
    pub lifecycle: Vec<NodeLifecycle>,
    pub queue: BinaryHeap<Reverse<ScheduledEvent>>,
    pub commits: Vec<CommitRecord>,
    pub highest_committed_term_by_key: BTreeMap<i32, (i32, NodeId, i32)>,
    pub violations: Vec<InvariantViolation>,
    pub next_client_val: i32,
    pub total_fuel: u64,
    pub trace_hasher: blake3::Hasher,
    pub trace_entries: Vec<TraceEntry>,
    pub record_trace_entries: bool,
    last_merkle_root: [u8; 32],
    pub fault_mode: FaultTapeMode,
    pub recorded_faults: Vec<ScheduledFault>,
    pub replay_cursor: usize,
    pub sometimes: SometimesSummary,
    pub snapshots: SnapshotStore<SimStateSnapshot>,
}

impl<N: SimNode> SimCluster<N> {
    pub fn new(
        seed: Seed64,
        nodes: Vec<N>,
        chaos: ChaosConfig,
        bug_mode: i32,
    ) -> Result<Self, DetError> {
        Self::with_fault_mode(seed, nodes, chaos, bug_mode, FaultTapeMode::Record)
    }

    pub fn with_fault_mode(
        seed: Seed64,
        nodes: Vec<N>,
        chaos: ChaosConfig,
        bug_mode: i32,
        fault_mode: FaultTapeMode,
    ) -> Result<Self, DetError> {
        let num_nodes = nodes.len() as u32;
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
            snapshots: SnapshotStore::new(),
        };

        for idx in 0..cluster.nodes.len() {
            cluster.nodes[idx].call_init(num_nodes, bug_mode)?;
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

    pub fn enable_trace_recording(&mut self, enabled: bool) {
        self.record_trace_entries = enabled;
    }

    pub fn set_fault_mode(&mut self, mode: FaultTapeMode) {
        self.fault_mode = mode;
        self.replay_cursor = 0;
    }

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
            let deliver_at = self.now.saturating_add(delay_ms * 1_000_000);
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
    }

    fn inject_replay_faults_for_step(&mut self, current_step: u64) {
        let mut to_enqueue = Vec::new();
        if let FaultTapeMode::Replay(ref tape) = self.fault_mode {
            while self.replay_cursor < tape.len()
                && tape[self.replay_cursor].trigger_step <= current_step
            {
                to_enqueue.push(tape[self.replay_cursor].clone());
                self.replay_cursor += 1;
            }
        }
        for sf in to_enqueue {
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
                    let inc = self.nodes[sf.target.0 as usize].incarnation();
                    self.push_event(
                        deliver_at,
                        sf.target,
                        Some(inc),
                        EventKind::CrashNode { restart_delay_ms },
                    );
                }
            }
        }
    }

    pub fn step_once(&mut self) -> Result<bool, DetError> {
        self.inject_replay_faults_for_step(self.steps_executed);

        let Some(Reverse(ev)) = self.queue.pop() else {
            return Ok(false);
        };
        debug_assert!(ev.deliver_at >= self.now);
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

        if let Some(expected_inc) = ev.target_incarnation {
            if self.nodes[idx].incarnation() != expected_inc {
                self.sometimes.hit("stale_event_dropped");
                self.record_trace(ev.seq_id, ev.target, trace_kind::STALE_DROPPED, &[]);
                return Ok(true);
            }
        }

        match ev.kind {
            EventKind::Tick => {
                if self.lifecycle[idx] == NodeLifecycle::Crashed {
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
                    .saturating_add(self.chaos.tick_interval_ms * 1_000_000);
                self.push_event(next_tick, ev.target, Some(inc), EventKind::Tick);

                // Client workload always runs identically in Record and Replay modes (uses net_rng, not fault_rng!)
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

                // Stochastic fault injection ONLY in Record mode (Replay mode uses explicit tape!)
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
                    self.now.saturating_add(restart_delay_ms * 1_000_000),
                    ev.target,
                    None,
                    EventKind::RestartNode,
                );
            }
            EventKind::RestartNode => {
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

    pub fn run(&mut self, max_steps: u64, stop_on_violation: bool) -> Result<RunReport, DetError> {
        let mut steps = 0;
        while steps < max_steps {
            if !self.step_once()? {
                break;
            }
            steps += 1;
            if stop_on_violation && !self.violations.is_empty() {
                break;
            }
        }
        let (snap_id, _) = self.snapshot(None)?;
        let root = self.snapshots.get(snap_id).unwrap().cluster_hash;
        self.snapshots.release(snap_id);

        Ok(RunReport {
            seed: self.seed,
            steps,
            sim_time_ns: self.now,
            total_fuel: self.total_fuel,
            commits: self.commits.clone(),
            violations: self.violations.clone(),
            recorded_faults: self.recorded_faults.clone(),
            sometimes: self.sometimes.clone(),
            trace_entries: self.trace_entries.clone(),
            cluster_merkle_root: root,
            trace_hash: PageHash(*self.trace_hasher.finalize().as_bytes()),
        })
    }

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
        };

        let id = self
            .snapshots
            .insert(parent, self.now, node_snaps, sim_state);
        Ok((id, total_dirty_pages))
    }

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
        self.violations.clear();
        Ok(patched_pages)
    }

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
        delivered: Vec<NetMessage>,
    }

    impl MockNode {
        fn new(id: NodeId, seed: Seed64, msg_key_to_send: i32) -> Self {
            Self {
                id,
                inc: IncarnationId(0),
                rng: seed.derive_node_rng(id, IncarnationId(0)),
                msg_key_to_send,
                delivered: Vec::new(),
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
                out.sent_msgs.push(NetMessage {
                    src: self.id,
                    dst: NodeId(1),
                    msg_type: 1,
                    term: 1,
                    key: self.msg_key_to_send,
                    val: 99,
                });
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
    fn trace_hash_and_entries_capture_delivered_message_key() {
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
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
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let seed = Seed64(22);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            chaos,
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
        let chaos = ChaosConfig {
            drop_prob_ppm: 0,
            partition_prob_ppm: 0,
            crash_prob_ppm: 0,
            client_write_prob_ppm: 0,
            ..ChaosConfig::default()
        };
        let seed = Seed64(33);
        let mut c = SimCluster::new(
            seed,
            vec![
                MockNode::new(NodeId(0), seed, 1),
                MockNode::new(NodeId(1), seed, 1),
            ],
            chaos,
            0,
        )
        .unwrap();
        c.push_event(SimTimeNs::from_ms(1), NodeId(999), None, EventKind::Tick);
        let err = c
            .step_once()
            .expect_err("out-of-bounds target must return DetError, not panic");
        assert!(err.to_string().contains("invalid event target"));
    }
}
