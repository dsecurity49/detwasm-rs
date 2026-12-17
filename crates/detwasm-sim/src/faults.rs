#![deny(clippy::disallowed_types)]
#![warn(missing_docs)]
//! Fault injection types, swarm chaos profiles, and network partition matrices.

use detwasm_types::{DetRng, NodeId, Seed64, SimTimeNs};
use serde::{Deserialize, Serialize};

use crate::scheduler::SchedulerMode;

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

impl FaultTapeMode {
    /// Stably sorts replay fault tapes so out-of-order entries never inject late.
    pub fn normalize(&mut self) {
        match self {
            Self::Replay(tape) => tape.sort_by_key(|f| (f.trigger_step, f.deliver_at)),
            Self::ReplayAnchored(tape) => tape.sort_by_key(|f| (f.deliver_at, f.target.0)),
            Self::Record => {}
        }
    }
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
    /// Optional explicit scheduler override (`Pos`, `Dpor`, `Ql`, etc.).
    #[serde(default)]
    pub scheduler_override: Option<SchedulerMode>,
}

impl SwarmProfile {
    /// Deterministically samples a sparse VOPR-style swarm regime from `seed`.
    pub fn sample(seed: Seed64, _base: &ChaosConfig) -> Self {
        let mut h = blake3::Hasher::new();
        h.update(b"detwasm-swarm-profile-v2:");
        h.update(&seed.0.to_le_bytes());
        let mut rng = DetRng::from_seed(*h.finalize().as_bytes(), 0);
        let mode = rng.gen_range_u64(0, 8);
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
                scheduler_override: None,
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
                scheduler_override: None,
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
                scheduler_override: None,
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
                scheduler_override: None,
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
                scheduler_override: Some(SchedulerMode::Urw { window_ms: 40 }),
            },
            5 => Self {
                regime: "pos_race".to_string(),
                enable_drops: rng.chance_ppm(600_000),
                enable_partitions: true,
                enable_crashes: rng.chance_ppm(600_000),
                drop_scale_pct: rng.gen_range_u64(60, 160) as u32,
                partition_scale_pct: rng.gen_range_u64(60, 180) as u32,
                crash_scale_pct: rng.gen_range_u64(60, 180) as u32,
                pctcp_depth: 0,
                use_urw: false,
                scheduler_override: Some(SchedulerMode::Pos { window_ms: 40 }),
            },
            6 => Self {
                regime: "dpor_minimal".to_string(),
                enable_drops: rng.chance_ppm(500_000),
                enable_partitions: true,
                enable_crashes: rng.chance_ppm(500_000),
                drop_scale_pct: rng.gen_range_u64(50, 150) as u32,
                partition_scale_pct: rng.gen_range_u64(50, 160) as u32,
                crash_scale_pct: rng.gen_range_u64(50, 160) as u32,
                pctcp_depth: 0,
                use_urw: false,
                scheduler_override: Some(SchedulerMode::Dpor { window_ms: 40 }),
            },
            7 => Self {
                regime: "ql_guided".to_string(),
                enable_drops: rng.chance_ppm(700_000),
                enable_partitions: true,
                enable_crashes: rng.chance_ppm(700_000),
                drop_scale_pct: rng.gen_range_u64(70, 170) as u32,
                partition_scale_pct: rng.gen_range_u64(70, 180) as u32,
                crash_scale_pct: rng.gen_range_u64(70, 180) as u32,
                pctcp_depth: 0,
                use_urw: false,
                scheduler_override: Some(SchedulerMode::Ql { window_ms: 40 }),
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
                scheduler_override: None,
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
        if let Some(sched) = self.scheduler_override {
            c.scheduler = sched;
        } else if self.pctcp_depth >= 1 {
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

/// Stochastic network, workload, and fault-injection parameters for [`crate::SimCluster`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
