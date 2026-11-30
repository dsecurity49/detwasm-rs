//! WASI-version-independent deterministic simulation core shared across WASI adapters.
//!
//! Keeps virtual clocks, socket hub coordination, cooperative fiber wakeups, fault
//! specifications, and cluster manifests decoupled from any specific WIT generation
//! (WASI 0.2.12 vs. future WASI 0.3).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use detwasm_types::{DetError, NodeId, PageHash, Seed64, SimTimeNs};
use serde::{Deserialize, Serialize};
use wasmtime::{Config, Engine};

use crate::sockets::DetSocketHub;
use crate::vfs::DiskFaultConfig;

/// Fixed deterministic wall-clock epoch (`2023-11-14T22:13:20Z`).
pub const DET_WALL_EPOCH_SECS: u64 = 1_700_000_000;

/// Shared single-threaded deterministic cluster state (uncontended `Mutex` satisfies `Send`).
pub struct ClusterShared {
    pub now: SimTimeNs,
    pub sockets: DetSocketHub,
    pub io_progress: bool,
    pub(crate) p3_wakers: Vec<Waker>,
}

impl ClusterShared {
    pub fn new(start_time: SimTimeNs, sockets: DetSocketHub) -> Self {
        Self {
            now: start_time,
            sockets,
            io_progress: false,
            p3_wakers: Vec::new(),
        }
    }

    /// Wake all pending WASI 0.3 stream/future tasks after socket I/O or virtual time advances.
    pub(crate) fn wake_all_p3(&mut self) {
        for w in self.p3_wakers.drain(..) {
            w.wake();
        }
    }
}

/// Future that yields `Poll::Pending` once to return control to the cluster scheduler.
pub(crate) struct YieldOnce(bool);

impl YieldOnce {
    pub(crate) fn new() -> Self {
        Self(false)
    }
}

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            Poll::Pending
        }
    }
}

/// Static no-op `Waker` used by the single-threaded cooperative fiber poll loop.
pub(crate) fn noop_waker() -> Waker {
    fn clone(_: *const ()) -> RawWaker {
        RawWaker::new(std::ptr::null(), &VTABLE)
    }
    fn noop(_: *const ()) {}
    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, noop, noop, noop);
    // SAFETY: vtable functions are pure no-ops operating on a null data pointer.
    unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) }
}

/// Structured host trap signaling `wasi:cli/exit.exit(...)`.
#[derive(Debug, Clone, Copy)]
pub struct DetWasiExit(pub i32);

impl fmt::Display for DetWasiExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "wasi:cli/exit({})", self.0)
    }
}

impl std::error::Error for DetWasiExit {}

/// Configuration for a deterministic WASI virtual host instance.
#[derive(Debug, Clone)]
pub struct DetWasiConfig {
    pub seed: Seed64,
    pub node_id: NodeId,
    pub incarnation: u64,
    pub start_time: SimTimeNs,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub stdin: Vec<u8>,
    pub fuel_budget: u64,
    pub max_memory_bytes: usize,
}

impl Default for DetWasiConfig {
    fn default() -> Self {
        Self {
            seed: Seed64(1),
            node_id: NodeId(0),
            incarnation: 0,
            start_time: SimTimeNs(0),
            args: vec!["guest.wasm".to_string()],
            env: Vec::new(),
            stdin: Vec::new(),
            fuel_budget: 50_000_000,
            max_memory_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Backwards-compatible alias for WASI Preview 2 callers.
pub type DetWasiP2Config = DetWasiConfig;

/// Outcome of running a deterministic WASI command component.
#[derive(Debug, Clone)]
pub struct WasiRunOutcome {
    pub node_id: NodeId,
    pub exit_code: i32,
    pub final_time: SimTimeNs,
    pub virtual_sleeps: u64,
    pub fuel_consumed: u64,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub vfs_merkle_root: PageHash,
    pub sockets_merkle_root: PageHash,
}

/// Backwards-compatible alias for WASI Preview 2 callers.
pub type WasiP2RunOutcome = WasiRunOutcome;

/// Build a deterministic `wasmtime::Engine` configured for Component Model WASI guests.
/// Seals NaN canonicalization, fuel metering, stack size, and disables relaxed SIMD.
pub fn build_wasi_component_engine() -> Result<Engine, DetError> {
    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.wasm_component_model_async(true);
    cfg.cranelift_nan_canonicalization(true);
    cfg.wasm_relaxed_simd(false);
    cfg.consume_fuel(true);
    cfg.epoch_interruption(false);
    cfg.memory_init_cow(false);
    cfg.memory_guard_size(64 * 1024);
    cfg.max_wasm_stack(1024 * 1024);
    cfg.async_stack_zeroing(true);
    cfg.macos_use_mach_ports(false);
    Engine::new(&cfg).map_err(|e| DetError::Runtime(e.to_string()))
}

/// Scheduled fault injected by a WASI cluster runner at an exact virtual timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasiClusterFault {
    PartitionNode {
        at_ms: u64,
        node: NodeId,
        isolated: bool,
    },
    LinkPartition {
        at_ms: u64,
        src: NodeId,
        dst: NodeId,
        partitioned: bool,
    },
    /// Drops the node's live Store and fiber, resets its sockets, crashes `DetVfs`
    /// back to durable storage with torn writes, and optionally restarts incarnation + 1.
    PowerLossCrash {
        at_ms: u64,
        node: NodeId,
        disk_cfg: DiskFaultConfig,
        restart_args: Option<Vec<String>>,
    },
    /// Enforce or clear a virtual disk byte quota (`ENOSPC`) on `node`'s `DetVfs`.
    SetDiskQuota {
        at_ms: u64,
        node: NodeId,
        max_bytes: Option<u64>,
    },
    /// Arm Linux `errseq_t` clean-page `EIO` injection on the next `fsync`/`sync_all` for `node`.
    InjectNextSyncEio { at_ms: u64, node: NodeId },
}

impl WasiClusterFault {
    pub(crate) fn at_ns(&self) -> u64 {
        let ms = match self {
            WasiClusterFault::PartitionNode { at_ms, .. }
            | WasiClusterFault::LinkPartition { at_ms, .. }
            | WasiClusterFault::PowerLossCrash { at_ms, .. }
            | WasiClusterFault::SetDiskQuota { at_ms, .. }
            | WasiClusterFault::InjectNextSyncEio { at_ms, .. } => *at_ms,
        };
        ms.saturating_mul(1_000_000)
    }
}

fn default_tcp_recv_buf() -> usize {
    64 * 1024
}

fn default_max_rounds() -> usize {
    20_000
}

fn default_fuel() -> u64 {
    50_000_000
}

/// Declarative per-node specification inside a `WasiClusterManifest`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiNodeSpec {
    pub id: u32,
    pub component: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: Vec<(String, String)>,
    #[serde(default = "default_fuel")]
    pub fuel: u64,
}

/// WASI adapter generation used by `WasiClusterManifest` and `ClusterTestHarness`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasiVersion {
    #[default]
    P2,
    P3,
}

/// Declarative multi-node WASI cluster test manifest (`cluster.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiClusterManifest {
    pub seed: u64,
    #[serde(default)]
    pub wasi_version: WasiVersion,
    #[serde(default)]
    pub tcp_delay_ms: u64,
    #[serde(default = "default_tcp_recv_buf")]
    pub tcp_recv_buf_bytes: usize,
    #[serde(default = "default_max_rounds")]
    pub max_rounds: usize,
    #[serde(default)]
    pub check_kv_linearizability: bool,
    pub nodes: Vec<WasiNodeSpec>,
    #[serde(default)]
    pub faults: Vec<WasiClusterFault>,
}

/// Result of executing a `WasiClusterManifest`.
#[derive(Debug, Clone)]
pub struct WasiClusterReport {
    pub outcomes: Vec<WasiRunOutcome>,
    pub final_sockets_merkle: PageHash,
}

/// Deterministically derive `count` cluster faults from `seed` using the isolated
/// fault PRNG stream so generated faults never perturb guest-internal RNG draws.
pub fn synthesize_fuzz_faults(
    seed: Seed64,
    nodes: &[(NodeId, Vec<String>)],
    count: usize,
    window_ms: u64,
) -> Vec<WasiClusterFault> {
    if count == 0 || nodes.is_empty() {
        return Vec::new();
    }
    let mut rng = seed.derive_fault_rng();
    let max_ms = window_ms.max(2);
    let n = nodes.len() as u64;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let at_ms = rng.gen_range_u64(1, max_ms);
        let idx = rng.gen_range_u64(0, n.saturating_sub(1)) as usize;
        let (node_id, args) = &nodes[idx];
        let kind = if n >= 2 {
            rng.gen_range_u64(0, 2)
        } else {
            rng.gen_range_u64(0, 1)
        };
        match kind {
            0 => out.push(WasiClusterFault::PowerLossCrash {
                at_ms,
                node: *node_id,
                disk_cfg: DiskFaultConfig::default(),
                restart_args: Some(args.clone()),
            }),
            1 => {
                out.push(WasiClusterFault::PartitionNode {
                    at_ms,
                    node: *node_id,
                    isolated: true,
                });
                let heal_ms = at_ms.saturating_add(rng.gen_range_u64(5, 25));
                if heal_ms <= max_ms {
                    out.push(WasiClusterFault::PartitionNode {
                        at_ms: heal_ms,
                        node: *node_id,
                        isolated: false,
                    });
                }
            }
            _ => {
                let peer_offset = rng.gen_range_u64(1, n.saturating_sub(1)) as usize;
                let dst = nodes[(idx + peer_offset) % nodes.len()].0;
                out.push(WasiClusterFault::LinkPartition {
                    at_ms,
                    src: *node_id,
                    dst,
                    partitioned: true,
                });
                let heal_ms = at_ms.saturating_add(rng.gen_range_u64(5, 25));
                if heal_ms <= max_ms {
                    out.push(WasiClusterFault::LinkPartition {
                        at_ms: heal_ms,
                        src: *node_id,
                        dst,
                        partitioned: false,
                    });
                }
            }
        }
    }
    sort_cluster_faults(&mut out);
    out
}

/// Sort scheduled cluster faults stably by virtual timestamp.
pub fn sort_cluster_faults(faults: &mut [WasiClusterFault]) {
    faults.sort_by_key(WasiClusterFault::at_ns);
}
