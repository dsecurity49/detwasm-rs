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
}

impl ClusterShared {
    pub fn new(start_time: SimTimeNs, sockets: DetSocketHub) -> Self {
        Self {
            now: start_time,
            sockets,
            io_progress: false,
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
}

impl WasiClusterFault {
    pub(crate) fn at_ns(&self) -> u64 {
        let ms = match self {
            WasiClusterFault::PartitionNode { at_ms, .. }
            | WasiClusterFault::LinkPartition { at_ms, .. }
            | WasiClusterFault::PowerLossCrash { at_ms, .. } => *at_ms,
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

/// Declarative multi-node WASI cluster test manifest (`cluster.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasiClusterManifest {
    pub seed: u64,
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
