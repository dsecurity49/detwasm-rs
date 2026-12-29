//! WASI-version-independent deterministic simulation core shared across WASI adapters.
//!
//! Keeps virtual clocks, socket hub coordination, cooperative fiber wakeups, fault
//! specifications, and cluster manifests decoupled from any specific WIT generation
//! (WASI 0.2.12 vs. WASI 0.3.0).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use detwasm_types::{DetError, NodeId, PageHash, Seed64, SimTimeNs, TraceEntry, trace_kind};
use serde::{Deserialize, Serialize};
use wasmtime::{Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig};

use crate::sockets::{
    DetSocketHub, GreyFailureConfig, SwizzleClogConfig, TcpPathologyConfig, UdpPathologyConfig,
};
use crate::vfs::{DetVfs, DiskFaultConfig, DiskLatencyModel, VfsError};

/// Fixed deterministic wall-clock epoch (`2023-11-14T22:13:20Z`).
pub const DET_WALL_EPOCH_SECS: u64 = 1_700_000_000;

/// Applies deterministic linear clock drift (`drift_ppm`) and non-negative offset
/// to a cluster-global monotonic timestamp in nanoseconds.
///
/// `drift_ppm` is clamped so the effective clock rate is always strictly positive (`>= 1 ppm`).
pub fn apply_monotonic_drift(global_ns: u64, offset_ns: i64, drift_ppm: i32) -> u64 {
    let rate_ppm = (1_000_000i128 + i128::from(drift_ppm)).max(1);
    let drifted = (i128::from(global_ns) * rate_ppm) / 1_000_000;
    let pos_offset = i128::from(offset_ns.max(0));
    (drifted + pos_offset).clamp(0, i128::from(u64::MAX)) as u64
}

/// Converts a guest-local monotonic deadline `local_when_ns` back into the earliest
/// cluster-global timestamp at which [`apply_monotonic_drift`] reaches `local_when_ns`.
pub fn local_monotonic_to_global_ns(local_when_ns: u64, offset_ns: i64, drift_ppm: i32) -> u64 {
    let pos_offset = i128::from(offset_ns.max(0));
    let target = i128::from(local_when_ns) - pos_offset;
    if target <= 0 {
        return 0;
    }
    let rate_ppm = (1_000_000i128 + i128::from(drift_ppm)).max(1);
    let global = (target * 1_000_000 + rate_ppm - 1) / rate_ppm;
    global.clamp(0, i128::from(u64::MAX)) as u64
}

/// Applies deterministic wall-clock offset (`offset_ns`, positive or negative) and linear
/// drift (`drift_ppm`) relative to [`DET_WALL_EPOCH_SECS`].
pub fn apply_wall_clock_skew(global_ns: u64, offset_ns: i64, drift_ppm: i32) -> u64 {
    let epoch_ns = i128::from(DET_WALL_EPOCH_SECS) * 1_000_000_000;
    let rate_ppm = (1_000_000i128 + i128::from(drift_ppm)).max(1);
    let drifted = (i128::from(global_ns) * rate_ppm) / 1_000_000;
    (epoch_ns + drifted + i128::from(offset_ns)).clamp(0, i128::from(u64::MAX)) as u64
}

/// Shared single-threaded deterministic cluster state (uncontended `Mutex` satisfies `Send`).
pub struct ClusterShared {
    /// Current logical cluster virtual time.
    pub now: SimTimeNs,
    /// Shared virtual TCP/UDP/DNS socket hub connecting all nodes.
    pub sockets: DetSocketHub,
    /// Flag raised whenever any node completes socket I/O so peers get re-polled immediately.
    pub io_progress: bool,
    /// Live Perfetto-compatible cluster timeline captured as events occur.
    pub trace_events: Vec<TraceEntry>,
    pub(crate) p3_wakers: Vec<Waker>,
}

impl ClusterShared {
    /// Initializes shared cluster state at `start_time` with the provided [`DetSocketHub`].
    pub fn new(start_time: SimTimeNs, sockets: DetSocketHub) -> Self {
        Self {
            now: start_time,
            sockets,
            io_progress: false,
            trace_events: Vec::new(),
            p3_wakers: Vec::new(),
        }
    }

    /// Appends a live deterministic [`TraceEntry`] at the current virtual cluster time.
    pub fn record_trace(
        &mut self,
        node_id: NodeId,
        event_kind: u16,
        flags: u32,
        state_merkle_root: [u8; 32],
    ) {
        let seq_id = self.trace_events.len() as u64;
        self.trace_events.push(TraceEntry {
            sim_time_ns: self.now.0,
            seq_id,
            node_id: detwasm_types::node_sentinel::to_legacy_u16(node_id.0),
            event_kind,
            flags,
            payload_ref: 0,
            payload_hash: [0u8; 16],
            state_merkle_root,
        });
    }

    /// Wakes all pending WASI 0.3 stream/future tasks after socket I/O or virtual time advances.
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

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            cx.waker().wake_by_ref();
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
    /// Root simulation seed used to derive this node's isolated PRNG stream.
    pub seed: Seed64,
    /// Dense node identifier within the cluster.
    pub node_id: NodeId,
    /// Restart incarnation number (incremented on power-loss reboot).
    pub incarnation: u64,
    /// Initial virtual monotonic clock timestamp.
    pub start_time: SimTimeNs,
    /// Guest `argv` entries (including program name at index 0).
    pub args: Vec<String>,
    /// Guest environment variables as `(key, value)` pairs.
    pub env: Vec<(String, String)>,
    /// Pre-buffered deterministic `stdin` bytes.
    pub stdin: Vec<u8>,
    /// Total Wasmtime instruction fuel budget granted to the guest.
    pub fuel_budget: u64,
    /// Maximum linear memory cap in bytes.
    pub max_memory_bytes: usize,
    /// Per-node deterministic wall-clock offset in nanoseconds (may be negative).
    pub clock_offset_ns: i64,
    /// Per-node deterministic linear clock drift in parts per million (e.g. `+50_000` = +5% fast).
    pub clock_drift_ppm: i32,
    /// Enable bytecode edge-coverage recording for instrumented WASI P2/P3 components.
    pub enable_cov_edges: bool,
    /// Enable CmpLog comparison-operand recording for instrumented WASI P2/P3 components.
    pub enable_cmplog: bool,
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
            clock_offset_ns: 0,
            clock_drift_ppm: 0,
            enable_cov_edges: false,
            enable_cmplog: false,
        }
    }
}

/// Backwards-compatible alias for WASI Preview 2 callers.
pub type DetWasiP2Config = DetWasiConfig;

/// Outcome of running a deterministic WASI command component or module.
#[derive(Debug, Clone)]
pub struct WasiRunOutcome {
    /// Node that produced this outcome.
    pub node_id: NodeId,
    /// Process exit status (`0` on clean exit).
    pub exit_code: i32,
    /// Final logical simulation timestamp when the node exited.
    pub final_time: SimTimeNs,
    /// Number of virtual clock sleeps executed by the guest.
    pub virtual_sleeps: u64,
    /// Total Wasm instruction fuel consumed.
    pub fuel_consumed: u64,
    /// Captured `stdout` bytes.
    pub stdout: Vec<u8>,
    /// Captured `stderr` bytes.
    pub stderr: Vec<u8>,
    /// Final BLAKE3 Merkle root of the node's virtual filesystem.
    pub vfs_merkle_root: PageHash,
    /// Final BLAKE3 Merkle root of the shared virtual socket hub.
    pub sockets_merkle_root: PageHash,
    /// Optional bytecode edge-coverage summary collected when coverage instrumentation is enabled.
    pub coverage: Option<detwasm_types::CoverageSummary>,
    /// Bounded sample of CmpLog comparison observations recorded during this node run.
    pub cmplog_sample: Vec<detwasm_types::CmpLogEntry>,
}

/// Default per-component deferred fuel overhead allowance for coverage/CmpLog probes.
pub const MAX_WASI_PROBE_FUEL_ALLOWANCE: u64 = 25_000_000;
/// Approximate instruction fuel cost of one `cov-hit` probe (`i32.const` + `call`).
pub const WASI_COV_HIT_FUEL_COST: u64 = 2;
/// Approximate instruction fuel cost of one `cmp-i32` / `cmp-i64` probe.
pub const WASI_CMP_PROBE_FUEL_COST: u64 = 4;
/// Maximum number of CmpLog entries retained in [`WasiRunOutcome::cmplog_sample`].
pub const MAX_WASI_CMPLOG_SAMPLE: usize = 256;

/// Host-side AFL++ edge-coverage & CmpLog accumulator for WASI P2/P3 components.
///
/// Fuel overhead from probe calls is tracked lazily in `pending_probe_refund` and NEVER applied
/// via `caller.set_fuel()` inside `cov-hit`/`cmp-*`, because Wasmtime 51's `set_fuel()` resets
/// the active `fuel_async_yield_interval` counter and would starve cooperative preemption.
#[derive(Debug, Clone)]
pub struct ComponentCovState {
    /// Whether edge-coverage recording is active.
    pub enabled: bool,
    /// Whether CmpLog recording is active.
    pub cmplog_enabled: bool,
    /// Previous edge location (`loc >> 1`) for AFL-style transition hashing.
    pub prev_loc: u32,
    /// Lazily allocated 65,536-byte AFL edge hit-count bitmap.
    pub edge_bitmap: Vec<u8>,
    /// Total edge hit events observed.
    pub total_hits: u64,
    /// Bounded CmpLog ring buffer.
    pub cmplog: crate::actor::CmpLogRing,
    /// Accumulated probe fuel overhead (for accounting without calling `set_fuel` inside hooks).
    pub pending_probe_refund: u64,
    /// Upper bound on probe fuel allowance.
    pub max_fuel_allowance: u64,
}

impl Default for ComponentCovState {
    fn default() -> Self {
        Self::new(false, false)
    }
}

impl ComponentCovState {
    /// Creates a new component coverage state with optional edge-coverage and CmpLog capture.
    pub fn new(enabled: bool, cmplog_enabled: bool) -> Self {
        Self {
            enabled,
            cmplog_enabled,
            prev_loc: 0,
            edge_bitmap: Vec::new(),
            total_hits: 0,
            cmplog: crate::actor::CmpLogRing::new(),
            pending_probe_refund: 0,
            max_fuel_allowance: MAX_WASI_PROBE_FUEL_ALLOWANCE,
        }
    }

    /// Records a single control-flow edge hit (`cov-hit(edge)`).
    #[inline]
    pub fn record_edge(&mut self, loc: u32) {
        self.pending_probe_refund = self
            .pending_probe_refund
            .saturating_add(WASI_COV_HIT_FUEL_COST)
            .min(self.max_fuel_allowance);
        if !self.enabled {
            return;
        }
        if self.edge_bitmap.is_empty() {
            self.edge_bitmap.resize(65_536, 0);
        }
        let idx = ((self.prev_loc ^ loc) as usize) & 0xFFFF;
        self.edge_bitmap[idx] = self.edge_bitmap[idx].saturating_add(1);
        self.prev_loc = loc >> 1;
        self.total_hits = self.total_hits.saturating_add(1);
    }

    /// Records a single comparison operand observation (`cmp-i32` / `cmp-i64`).
    #[inline]
    pub fn record_cmp(&mut self, site_id: u32, lhs: u64, rhs: u64, unsigned: bool) {
        self.pending_probe_refund = self
            .pending_probe_refund
            .saturating_add(WASI_CMP_PROBE_FUEL_COST)
            .min(self.max_fuel_allowance);
        if !self.cmplog_enabled {
            return;
        }
        self.cmplog.record(site_id, lhs, rhs, unsigned);
    }

    /// Computes a deterministic [`detwasm_types::CoverageSummary`] with AFL hit-bucket hashing
    /// and bias-corrected Chao1 asymptotic edge richness estimation.
    pub fn summary(&self) -> Option<detwasm_types::CoverageSummary> {
        if !self.enabled && !self.cmplog_enabled {
            return None;
        }
        let mut unique_edges = 0u64;
        let mut f1 = 0u64;
        let mut f2 = 0u64;
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"detwasm-wasi-cov-v1:");
        for (i, &cnt) in self.edge_bitmap.iter().enumerate() {
            if cnt > 0 {
                unique_edges += 1;
                if cnt == 1 {
                    f1 += 1;
                } else if cnt == 2 {
                    f2 += 1;
                }
                let bucket: u8 = match cnt {
                    1 => 1,
                    2 => 2,
                    3 => 4,
                    4..=7 => 8,
                    8..=15 => 16,
                    16..=31 => 32,
                    32..=127 => 64,
                    _ => 128,
                };
                hasher.update(&(i as u16).to_le_bytes());
                hasher.update(&[bucket]);
            }
        }
        let hash = hasher.finalize();
        let b = hash.as_bytes();
        let bitmap_hash = u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
        Some(detwasm_types::CoverageSummary {
            unique_edges,
            total_hits: self.total_hits,
            cmplog_entries: self.cmplog.total_recorded(),
            bitmap_hash,
            chao1_estimated_edges: detwasm_types::chao1_bias_corrected(unique_edges, f1, f2),
        })
    }

    /// Returns a bounded sample of recorded CmpLog entries for guided fault mutation.
    pub fn cmplog_sample(&self) -> Vec<detwasm_types::CmpLogEntry> {
        if !self.cmplog_enabled {
            return Vec::new();
        }
        self.cmplog
            .entries()
            .into_iter()
            .take(MAX_WASI_CMPLOG_SAMPLE)
            .collect()
    }
}

/// Backwards-compatible alias for WASI Preview 2 callers.
pub type WasiP2RunOutcome = WasiRunOutcome;

/// Configurable sizing limits for Wasmtime's pre-allocated pooling allocator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WasiPoolConfig {
    /// Maximum concurrent component instances (also scales core instances, memories, tables, stacks).
    pub max_instances: u32,
    /// Maximum linear memory bytes per pooled instance.
    pub max_memory_bytes: usize,
}

impl Default for WasiPoolConfig {
    fn default() -> Self {
        Self {
            max_instances: 32,
            max_memory_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Builds a deterministic `wasmtime::Engine` configured for Component Model WASI guests.
///
/// Seals NaN canonicalization, fuel metering, stack size, async stack zeroing, and disables
/// relaxed SIMD and macOS Mach ports so execution is bit-exact across hosts.
pub fn build_wasi_component_engine() -> Result<Engine, DetError> {
    build_wasi_component_engine_with_pool_config(false, WasiPoolConfig::default())
}

/// Builds a deterministic Component Model WASI engine with optional pre-allocated pooling allocator.
pub fn build_wasi_component_engine_with_options(
    use_pooling_allocator: bool,
) -> Result<Engine, DetError> {
    build_wasi_component_engine_with_pool_config(use_pooling_allocator, WasiPoolConfig::default())
}

#[inline]
const fn wasi_component_guard_bytes() -> u64 {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        64 * 1024
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        0
    }
}

/// Builds a deterministic Component Model WASI engine with explicit [`WasiPoolConfig`] sizing.
pub fn build_wasi_component_engine_with_pool_config(
    use_pooling_allocator: bool,
    pool_cfg: WasiPoolConfig,
) -> Result<Engine, DetError> {
    let mut cfg = Config::new();
    cfg.wasm_component_model(true);
    cfg.wasm_component_model_async(true);
    cfg.cranelift_nan_canonicalization(true);
    cfg.shared_memory(false);
    cfg.wasm_gc(false);
    cfg.wasm_relaxed_simd(false);
    cfg.consume_fuel(true);
    cfg.epoch_interruption(false);
    cfg.memory_init_cow(false);
    cfg.memory_guard_size(wasi_component_guard_bytes());
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    cfg.signals_based_traps(false);
    cfg.max_wasm_stack(1024 * 1024);
    cfg.async_stack_zeroing(true);
    cfg.wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Enable);
    cfg.macos_use_mach_ports(false);
    if use_pooling_allocator {
        let max_inst = pool_cfg.max_instances.max(1);
        let max_mem = pool_cfg.max_memory_bytes.max(65_536);
        let mut pool = PoolingAllocationConfig::default();
        pool.total_component_instances(max_inst);
        pool.total_core_instances(max_inst.saturating_mul(2));
        pool.total_memories(max_inst.saturating_mul(2));
        pool.total_tables(max_inst.saturating_mul(4));
        pool.total_stacks(max_inst);
        pool.max_memory_size(max_mem);
        pool.linear_memory_keep_resident(0);
        pool.table_keep_resident(0);
        cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(pool));
    }
    Engine::new(&cfg).map_err(|e| DetError::Runtime(e.to_string()))
}

/// Scheduled fault injected by a WASI cluster runner at an exact virtual timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasiClusterFault {
    /// Symmetrically isolate or heal `node` across all cluster peers.
    PartitionNode {
        /// Virtual timestamp (ms) when the fault fires.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
        /// `true` to isolate; `false` to heal.
        isolated: bool,
    },
    /// Partition or heal a directed link from `src` to `dst`.
    LinkPartition {
        /// Virtual timestamp (ms) when the fault fires.
        at_ms: u64,
        /// Source node ID.
        src: NodeId,
        /// Destination node ID.
        dst: NodeId,
        /// `true` to blackhole traffic; `false` to heal.
        partitioned: bool,
    },
    /// Drops the node's live Store and fiber, resets its sockets, crashes `DetVfs`
    /// back to durable storage with torn writes, and optionally restarts incarnation + 1.
    PowerLossCrash {
        /// Virtual timestamp (ms) when power loss occurs.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
        /// Torn-write and sync-loss parameters applied to `DetVfs`.
        #[serde(default)]
        disk_cfg: DiskFaultConfig,
        /// If `Some(args)`, immediately reboot the node with those arguments.
        restart_args: Option<Vec<String>>,
    },
    /// Enforces or clears a virtual disk byte quota (`ENOSPC`) on `node`'s `DetVfs`.
    SetDiskQuota {
        /// Virtual timestamp (ms) when the quota changes.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
        /// Byte limit (`None` clears the quota).
        max_bytes: Option<u64>,
    },
    /// Arms Linux `errseq_t` clean-page `EIO` injection on the next `fsync`/`sync_all` for `node`.
    InjectNextSyncEio {
        /// Virtual timestamp (ms) when the `EIO` trigger is armed.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
    },
    /// Clogs directed TCP link `(src -> dst)` for `duration_ms` without reordering bytes.
    ClogLink {
        /// Virtual timestamp (ms) when the clog begins.
        at_ms: u64,
        /// Source node ID.
        src: NodeId,
        /// Destination node ID.
        dst: NodeId,
        /// Clog duration in virtual milliseconds.
        duration_ms: u64,
    },
    /// Injects silent bitrot (XOR bitflip) into a durable file on `node`'s `DetVfs`.
    CorruptDiskSector {
        /// Virtual timestamp (ms) when silent corruption occurs.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
        /// Canonical VFS path (e.g. `"/wal.log"`).
        path: String,
        /// Byte offset to corrupt.
        byte_offset: u64,
        /// Bitmask XORed into the target byte (e.g. `0xFF`).
        xor_mask: u8,
    },
    /// Permanently wipes all durable and cached filesystem state on `node` (simulating
    /// bare-metal disk replacement or total storage loss), drops its live Store and sockets,
    /// and optionally restarts incarnation + 1 against an empty disk.
    WipeDisk {
        /// Virtual timestamp (ms) when the disk wipe occurs.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
        /// If `Some(args)`, immediately reboot the node with those arguments on the wiped disk.
        #[serde(default)]
        restart_args: Option<Vec<String>>,
    },
    /// Performs a rolling binary upgrade on `node`: drops its live Store and sockets, rolls
    /// `DetVfs` cleanly back to durable storage, compiles `new_wasm`, and restarts
    /// incarnation + 1 running the replacement WASI component.
    UpgradeNode {
        /// Virtual timestamp (ms) when the upgrade occurs.
        at_ms: u64,
        /// Target node ID.
        node: NodeId,
        /// Path to the replacement `.wasm` component binary.
        new_wasm: String,
        /// Optional argv override on restart; `None` preserves the node's existing arguments.
        #[serde(default)]
        restart_args: Option<Vec<String>>,
    },
}

impl WasiClusterFault {
    /// Returns the scheduled virtual timestamp of this fault in nanoseconds.
    pub fn at_ns(&self) -> u64 {
        let ms = match self {
            WasiClusterFault::PartitionNode { at_ms, .. }
            | WasiClusterFault::LinkPartition { at_ms, .. }
            | WasiClusterFault::PowerLossCrash { at_ms, .. }
            | WasiClusterFault::SetDiskQuota { at_ms, .. }
            | WasiClusterFault::InjectNextSyncEio { at_ms, .. }
            | WasiClusterFault::ClogLink { at_ms, .. }
            | WasiClusterFault::CorruptDiskSector { at_ms, .. }
            | WasiClusterFault::WipeDisk { at_ms, .. }
            | WasiClusterFault::UpgradeNode { at_ms, .. } => *at_ms,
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

/// Declarative per-node specification inside a [`WasiClusterManifest`].
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasiNodeSpec {
    /// Zero-based node ID.
    pub id: u32,
    /// Path to the WASI component `.wasm` binary.
    pub component: String,
    /// Guest arguments passed after `argv[0]`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Guest environment variables.
    #[serde(default)]
    pub env: Vec<(String, String)>,
    /// Instruction fuel budget for this node.
    #[serde(default = "default_fuel")]
    pub fuel: u64,
    /// Per-node deterministic wall-clock offset in nanoseconds (may be negative).
    #[serde(default)]
    pub clock_offset_ns: i64,
    /// Per-node deterministic linear clock drift in parts per million.
    #[serde(default)]
    pub clock_drift_ppm: i32,
}

/// WASI adapter generation used by [`WasiClusterManifest`] and [`crate::harness::ClusterTestHarness`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasiVersion {
    /// WASI 0.2.12 (`wasi:cli@0.2.12`).
    #[default]
    P2,
    /// WASI 0.3.0 (`wasi:cli@0.3.0` async streams/futures).
    P3,
}

/// Declarative multi-node WASI cluster test manifest (`cluster.json`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasiClusterManifest {
    /// Root simulation seed.
    pub seed: u64,
    /// Target WASI adapter generation (`p2` or `p3`).
    #[serde(default)]
    pub wasi_version: WasiVersion,
    /// Default one-way virtual TCP latency in milliseconds.
    #[serde(default)]
    pub tcp_delay_ms: u64,
    /// Per-socket TCP receive buffer cap in bytes for backpressure modeling.
    #[serde(default = "default_tcp_recv_buf")]
    pub tcp_recv_buf_bytes: usize,
    /// Protocol-honest TCP stream pathologies (monotonic jitter, clogging, short reads, RST).
    #[serde(default)]
    pub tcp_pathology: TcpPathologyConfig,
    /// Protocol-honest UDP datagram pathologies (loss / duplication).
    #[serde(default)]
    pub udp_pathology: UdpPathologyConfig,
    /// HotOS '17 grey-failure pathologies (asymmetric drops, Pareto tail, slow-loris, bandwidth).
    #[serde(default)]
    pub grey_failure: GreyFailureConfig,
    /// Optional FoundationDB-style rolling SwizzleClog configuration.
    #[serde(default)]
    pub swizzle_clog: Option<SwizzleClogConfig>,
    /// Virtual interval in milliseconds between SwizzleClog wave rotations (default 500 ms).
    #[serde(default = "default_swizzle_clog_interval_ms")]
    pub swizzle_clog_interval_ms: u64,
    /// Deterministic fail-slow disk latency model applied to all WASI filesystem ops (`read`, `write`, `sync`, `sync_data`).
    #[serde(default)]
    pub disk_latency: DiskLatencyModel,
    /// TigerBeetle/Amnesia storage fault model applied to all nodes' `DetVfs`.
    #[serde(default)]
    pub disk_faults: DiskFaultConfig,
    /// Maximum cooperative scheduler rounds before aborting.
    #[serde(default = "default_max_rounds")]
    pub max_rounds: usize,
    /// When `true`, parse KV operation logs from stdout and run Porcupine linearizability checks.
    #[serde(default)]
    pub check_kv_linearizability: bool,
    /// When `true`, evaluate fair-recovery liveness convergence across the post-fault healing tail.
    #[serde(default)]
    pub check_liveness: bool,
    /// Virtual milliseconds reserved as the post-fault healing tail for liveness checks (default 2000 ms).
    #[serde(default = "default_liveness_healing_tail_ms")]
    pub liveness_healing_tail_ms: u64,
    /// Use Wasmtime's pre-allocated pooling allocator for high-throughput WASI component runs.
    #[serde(default)]
    pub use_pooling_allocator: bool,
    /// Optional explicit sizing for Wasmtime's pooling allocator (overrides 32-instance / 64 MiB defaults).
    #[serde(default)]
    pub pool_config: Option<WasiPoolConfig>,
    /// When `true`, enable per-node virtual `NodeNetNs` loopback isolation and `10.0.<hi>.<lo>` cluster IPs.
    #[serde(default)]
    pub isolate_loopback: bool,
    /// Cluster node definitions.
    pub nodes: Vec<WasiNodeSpec>,
    /// Explicit scheduled faults.
    #[serde(default)]
    pub faults: Vec<WasiClusterFault>,
    /// Enable load-time bytecode edge-coverage instrumentation for WASI P2/P3 components.
    #[serde(default)]
    pub enable_cov_edges: bool,
    /// Enable load-time CmpLog comparison-operand instrumentation for WASI P2/P3 components.
    #[serde(default)]
    pub enable_cmplog: bool,
    /// Maximum CmpLog comparison sites instrumented per component (default 4096).
    #[serde(default = "default_max_cmplog_sites")]
    pub max_cmplog_sites: u32,
    /// Maximum fault mutations applied per guided fuzzing iteration (default 8).
    #[serde(default = "default_max_fault_mutations")]
    pub max_fault_mutations: usize,
    /// Seed initial guided fuzzing runs with a Taguchi/AETG strength-2 orthogonal covering array.
    #[serde(default)]
    pub ortho_seed: bool,
    /// Quorum crash policy during guided fuzzing (`safety` or `liveness`).
    #[serde(default)]
    pub fault_policy: detwasm_types::FaultPolicy,
}

fn default_max_cmplog_sites() -> u32 {
    crate::instrument::MAX_CMPLOG_SITES
}

fn default_max_fault_mutations() -> usize {
    8
}

fn default_swizzle_clog_interval_ms() -> u64 {
    500
}

fn default_liveness_healing_tail_ms() -> u64 {
    2_000
}

/// Result of executing a [`WasiClusterManifest`].
#[derive(Debug, Clone)]
pub struct WasiClusterReport {
    /// Per-node execution outcomes.
    pub outcomes: Vec<WasiRunOutcome>,
    /// Final BLAKE3 Merkle root of the shared socket hub.
    pub final_sockets_merkle: PageHash,
    /// Unified Perfetto-compatible deterministic cluster timeline entries.
    pub trace_entries: Vec<TraceEntry>,
    /// Assertion observations preserved from earlier node incarnations cleared on restart.
    pub prior_assertions: detwasm_sim::AssertionMatrix,
    /// Aggregated cluster-wide bytecode coverage summary when coverage instrumentation is enabled.
    pub coverage_summary: Option<detwasm_types::CoverageSummary>,
    /// Final per-node VFS snapshots captured at cluster completion for Studio VFS diffing.
    pub final_vfs_snapshots: Vec<(NodeId, crate::vfs::DetVfsSnapshot)>,
}

/// Normalizes `restart_args` so callers can pass either full argv (`["guest.wasm", "recover"]`)
/// or flag-only args (`["recover"]`) matching `WasiNodeSpec::args` without losing `argv[0]`.
pub fn normalize_restart_args(
    current_args: &[String],
    restart_args: Vec<String>,
    override_argv0: Option<&str>,
) -> Vec<String> {
    let default_argv0 = override_argv0.or_else(|| current_args.first().map(String::as_str));
    let Some(argv0) = default_argv0 else {
        return restart_args;
    };
    let already_has_argv0 = restart_args.first().is_some_and(|first| {
        first == argv0
            || current_args.first().is_some_and(|c| c == first)
            || first.ends_with(".wasm")
    });
    if already_has_argv0 {
        restart_args
    } else {
        let mut out = Vec::with_capacity(restart_args.len() + 1);
        out.push(argv0.to_string());
        out.extend(restart_args);
        out
    }
}

/// Folds any guest property markers from `prev` into `prior` before clearing a node's outcome on restart.
pub fn preserve_prior_assertions(
    prior: &mut detwasm_sim::AssertionMatrix,
    prev: &Option<WasiRunOutcome>,
) {
    if let Some(o) = prev.as_ref() {
        let props = parse_wasi_property_markers(&o.stdout, &o.stderr);
        prior.merge(&props.to_assertion_matrix(&[]));
    }
}

/// Builds a canonical Perfetto-compatible [`TraceEntry`] timeline from scheduled WASI cluster
/// faults, per-node outcomes, and guest property-marker violations.
pub fn build_wasi_cluster_trace(
    faults: &[WasiClusterFault],
    outcomes: &[WasiRunOutcome],
    final_sockets_merkle: PageHash,
) -> Vec<TraceEntry> {
    let mut raw: Vec<(u64, u16, u16, u32, [u8; 32])> = Vec::new();
    for f in faults {
        let t = f.at_ns();
        match f {
            WasiClusterFault::PartitionNode { node, isolated, .. } => {
                let kind = if *isolated {
                    trace_kind::PARTITION_ON
                } else {
                    trace_kind::PARTITION_OFF
                };
                raw.push((
                    t,
                    detwasm_types::node_sentinel::to_legacy_u16(node.0),
                    kind,
                    u32::from(*isolated),
                    [0u8; 32],
                ));
            }
            WasiClusterFault::LinkPartition {
                src,
                dst,
                partitioned,
                ..
            } => {
                let kind = if *partitioned {
                    trace_kind::PARTITION_ON
                } else {
                    trace_kind::PARTITION_OFF
                };
                raw.push((
                    t,
                    detwasm_types::node_sentinel::to_legacy_u16(src.0),
                    kind,
                    dst.0,
                    [0u8; 32],
                ));
            }
            WasiClusterFault::PowerLossCrash {
                node, restart_args, ..
            } => {
                let n16 = detwasm_types::node_sentinel::to_legacy_u16(node.0);
                raw.push((t, n16, trace_kind::NODE_CRASH, 0, [0u8; 32]));
                if restart_args.is_some() {
                    raw.push((
                        t.saturating_add(1),
                        n16,
                        trace_kind::NODE_RESTART,
                        1,
                        [0u8; 32],
                    ));
                }
            }
            WasiClusterFault::SetDiskQuota {
                node, max_bytes, ..
            } => {
                raw.push((
                    t,
                    detwasm_types::node_sentinel::to_legacy_u16(node.0),
                    trace_kind::TICK,
                    max_bytes.unwrap_or(0) as u32,
                    [0u8; 32],
                ));
            }
            WasiClusterFault::CorruptDiskSector { node, xor_mask, .. } => {
                raw.push((
                    t,
                    detwasm_types::node_sentinel::to_legacy_u16(node.0),
                    trace_kind::NODE_CRASH,
                    0xB170_0000 | u32::from(*xor_mask),
                    [0u8; 32],
                ));
            }
            WasiClusterFault::InjectNextSyncEio { node, .. } => {
                raw.push((
                    t,
                    detwasm_types::node_sentinel::to_legacy_u16(node.0),
                    trace_kind::NODE_CRASH,
                    0xE10,
                    [0u8; 32],
                ));
            }
            WasiClusterFault::ClogLink {
                src,
                dst,
                duration_ms,
                ..
            } => {
                let s16 = detwasm_types::node_sentinel::to_legacy_u16(src.0);
                raw.push((t, s16, trace_kind::PARTITION_ON, dst.0, [0u8; 32]));
                raw.push((
                    t.saturating_add(duration_ms.saturating_mul(1_000_000)),
                    s16,
                    trace_kind::PARTITION_OFF,
                    dst.0,
                    [0u8; 32],
                ));
            }
            WasiClusterFault::WipeDisk {
                node, restart_args, ..
            } => {
                let n16 = detwasm_types::node_sentinel::to_legacy_u16(node.0);
                raw.push((t, n16, trace_kind::NODE_CRASH, 0xD15C_0000, [0u8; 32]));
                if restart_args.is_some() {
                    raw.push((
                        t.saturating_add(1),
                        n16,
                        trace_kind::NODE_RESTART,
                        0xD15C_0001,
                        [0u8; 32],
                    ));
                }
            }
            WasiClusterFault::UpgradeNode { node, .. } => {
                let n16 = detwasm_types::node_sentinel::to_legacy_u16(node.0);
                raw.push((t, n16, trace_kind::NODE_CRASH, 0x0B6D_0000, [0u8; 32]));
                raw.push((
                    t.saturating_add(1),
                    n16,
                    trace_kind::NODE_RESTART,
                    0x0B6D_0001,
                    [0u8; 32],
                ));
            }
        }
    }
    for out in outcomes {
        let props = parse_wasi_property_markers(&out.stdout, &out.stderr);
        let n16 = detwasm_types::node_sentinel::to_legacy_u16(out.node_id.0);
        raw.push((
            out.final_time.0,
            n16,
            trace_kind::COMMIT,
            out.exit_code as u32,
            out.vfs_merkle_root.0,
        ));
        if out.exit_code != 0
            || !props.always_violations.is_empty()
            || !props.unreachable_hits.is_empty()
        {
            raw.push((
                out.final_time.0,
                n16,
                trace_kind::VIOLATION,
                out.exit_code as u32,
                final_sockets_merkle.0,
            ));
        }
    }
    raw.sort_by_key(|(t, node, kind, _, _)| (*t, *node, *kind));
    raw.into_iter()
        .enumerate()
        .map(
            |(seq, (sim_time_ns, node_id, event_kind, flags, state_merkle_root))| TraceEntry {
                sim_time_ns,
                seq_id: seq as u64,
                node_id,
                event_kind,
                flags,
                payload_ref: 0,
                payload_hash: [0u8; 16],
                state_merkle_root,
            },
        )
        .collect()
}

/// Deterministically derives `count` cluster faults from `seed` using the isolated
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
            rng.gen_range_u64(0, 5)
        } else {
            rng.gen_range_u64(0, 3)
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
            2 => out.push(WasiClusterFault::InjectNextSyncEio {
                at_ms,
                node: *node_id,
            }),
            3 => {
                let quota_kb = rng.gen_range_u64(4, 256);
                out.push(WasiClusterFault::SetDiskQuota {
                    at_ms,
                    node: *node_id,
                    max_bytes: Some(quota_kb * 1024),
                });
                let heal_ms = at_ms.saturating_add(rng.gen_range_u64(5, 25));
                if heal_ms <= max_ms {
                    out.push(WasiClusterFault::SetDiskQuota {
                        at_ms: heal_ms,
                        node: *node_id,
                        max_bytes: None,
                    });
                }
            }
            4 => {
                let peer_offset = rng.gen_range_u64(1, n.saturating_sub(1)) as usize;
                let dst = nodes[(idx + peer_offset) % nodes.len()].0;
                out.push(WasiClusterFault::ClogLink {
                    at_ms,
                    src: *node_id,
                    dst,
                    duration_ms: rng.gen_range_u64(5, 30),
                });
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

/// Sorts scheduled cluster faults stably by virtual timestamp.
pub fn sort_cluster_faults(faults: &mut [WasiClusterFault]) {
    faults.sort_by_key(WasiClusterFault::at_ns);
}

/// Structured property observations parsed from WASI 0.2/0.3 guest stdout/stderr markers.
///
/// Unmodified WASI guests can emit single-line markers without custom WIT imports:
/// - `DETWASM_ALWAYS <id> <0|1>`
/// - `DETWASM_SOMETIMES <id> <0|1>`
/// - `DETWASM_UNREACHABLE <id>`
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WasiPropertyReport {
    /// Property IDs where `DETWASM_ALWAYS <id> 1` was emitted.
    pub always_passes: Vec<String>,
    /// Property IDs where `DETWASM_ALWAYS <id> 0` was emitted.
    pub always_violations: Vec<String>,
    /// Property IDs where `DETWASM_SOMETIMES <id> 1` was emitted.
    pub sometimes_hits: Vec<String>,
    /// Property IDs where `DETWASM_SOMETIMES <id> 0` was emitted.
    pub sometimes_misses: Vec<String>,
    /// Property IDs where `DETWASM_UNREACHABLE <id>` was emitted.
    pub unreachable_hits: Vec<String>,
    /// Numeric guidance observations (`DETWASM_GUIDE_NUM <id> <signed_gap>`).
    pub guidance_numeric: Vec<(String, i64)>,
    /// Boolean guidance observations (`DETWASM_GUIDE_BOOL <id> <bitmask>`).
    pub guidance_bool: Vec<(String, u64)>,
}

impl WasiPropertyReport {
    /// Builds a 5-state Antithesis [`detwasm_sim::AssertionMatrix`] from parsed WASI property markers.
    pub fn to_assertion_matrix(&self, required_sometimes: &[&str]) -> detwasm_sim::AssertionMatrix {
        let mut matrix = detwasm_sim::AssertionMatrix::default();
        for id in &self.always_passes {
            matrix.record_always(id, true);
        }
        for id in &self.always_violations {
            matrix.record_always(id, false);
        }
        for id in &self.sometimes_hits {
            matrix.record_sometimes(id, true);
        }
        for id in &self.sometimes_misses {
            matrix.record_sometimes(id, false);
        }
        for id in &self.unreachable_hits {
            matrix.record_unreachable(id);
        }
        matrix.require_sometimes(required_sometimes);
        matrix
    }
}

/// Parses `DETWASM_ALWAYS`, `DETWASM_SOMETIMES`, `DETWASM_UNREACHABLE`, `DETWASM_GUIDE_NUM`,
/// and `DETWASM_GUIDE_BOOL` lines from WASI guest `stdout` and `stderr` buffers.
pub fn parse_wasi_property_markers(stdout: &[u8], stderr: &[u8]) -> WasiPropertyReport {
    let mut rep = WasiPropertyReport::default();
    for buf in [stdout, stderr] {
        let text = String::from_utf8_lossy(buf);
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["DETWASM_ALWAYS", id, "1" | "true"] => {
                    rep.always_passes.push((*id).to_string());
                }
                ["DETWASM_ALWAYS", id, "0" | "false"] => {
                    rep.always_violations.push((*id).to_string());
                }
                ["DETWASM_SOMETIMES", id, "1" | "true"] => {
                    rep.sometimes_hits.push((*id).to_string());
                }
                ["DETWASM_SOMETIMES", id, "0" | "false"] => {
                    rep.sometimes_misses.push((*id).to_string());
                }
                ["DETWASM_UNREACHABLE", id] => {
                    rep.unreachable_hits.push((*id).to_string());
                }
                ["DETWASM_GUIDE_NUM", id, val] => {
                    if let Ok(v) = val.parse::<i64>() {
                        rep.guidance_numeric.push(((*id).to_string(), v));
                    }
                }
                ["DETWASM_GUIDE_BOOL", id, val] => {
                    if let Ok(v) = val.parse::<u64>() {
                        rep.guidance_bool.push(((*id).to_string(), v));
                    }
                }
                _ => {}
            }
        }
    }
    rep
}

/// Checks whether canonical `resolved` stays within capability root `base_dir`.
fn is_within_base_dir(base_dir: &str, resolved: &str) -> bool {
    if base_dir == "/" {
        resolved.starts_with('/')
    } else {
        resolved == base_dir
            || resolved
                .strip_prefix(base_dir)
                .is_some_and(|rest| rest.starts_with('/'))
    }
}

/// Hard per-node ceiling on captured WASI stdout/stderr bytes so guest output cannot bypass `StoreLimits`.
pub(crate) const MAX_CAPTURED_STDIO_BYTES: usize = 16 * 1024 * 1024;

/// Appends `chunk` into a host-captured stdio buffer up to [`MAX_CAPTURED_STDIO_BYTES`].
pub(crate) fn append_bounded_stdio(buf: &mut Vec<u8>, chunk: &[u8]) -> bool {
    let rem = MAX_CAPTURED_STDIO_BYTES.saturating_sub(buf.len());
    if rem > 0 {
        buf.extend_from_slice(&chunk[..chunk.len().min(rem)]);
    }
    chunk.len() > rem
}

/// Validates that a raw symlink target returned by `readlink_at` is non-absolute.
/// Relative targets (including multi-hop `s/../../keep`) are preserved verbatim; sandbox
/// containment is enforced on actual symlink traversal in [`resolve_contained_path`].
pub(crate) fn validate_contained_symlink_target(
    _base_dir: &str,
    _link_full_path: &str,
    target: &str,
) -> Result<(), VfsError> {
    if target.starts_with('/') || target.contains('\0') {
        return Err(VfsError::NotPermitted);
    }
    Ok(())
}

/// Resolves guest path `rel` strictly within capability directory `base_dir`.
/// Rejects leading `/`, `..` escaping above `base_dir`, and symlinks resolving outside `base_dir`.
pub(crate) fn resolve_contained_path(
    vfs: &DetVfs,
    base_dir: &str,
    rel: &str,
    follow_final: bool,
) -> Result<String, VfsError> {
    if rel.contains('\0') {
        return Err(VfsError::InvalidPath);
    }
    if rel.is_empty() {
        return Err(VfsError::NotFound);
    }
    if rel.starts_with('/') {
        return Err(VfsError::NotPermitted);
    }
    // Walk segments relative to `base_dir`, expanding intermediate symlinks BEFORE resolving `..`
    // so `symlink/..` resolves relative to the symlink target rather than lexically cancelling it.
    let base_clean = if base_dir == "/" {
        String::new()
    } else {
        base_dir.trim_end_matches('/').to_string()
    };
    let raw_joined = if base_clean.is_empty() {
        format!("/{rel}")
    } else {
        format!("{base_clean}/{rel}")
    };
    // Guard against escaping above `base_dir` via leading `..` when there is no symlink to expand.
    let mut depth: isize = 0;
    for seg in rel.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(VfsError::NotPermitted);
                }
            }
            _ => depth += 1,
        }
    }
    let resolved = vfs.resolve_path_following(&raw_joined, follow_final)?;
    if !is_within_base_dir(base_dir, &resolved) {
        return Err(VfsError::NotPermitted);
    }
    Ok(resolved)
}

/// Validates a WASI `symlink_at` target: rejects absolute paths, empty targets, and NUL bytes.
pub(crate) fn validate_symlink_target(target: &str) -> Result<(), VfsError> {
    if target.contains('\0') {
        return Err(VfsError::InvalidPath);
    }
    if target.is_empty() {
        return Err(VfsError::NotFound);
    }
    if target.starts_with('/') {
        return Err(VfsError::NotPermitted);
    }
    Ok(())
}

/// Compact deterministic resource table mapping wrapping non-zero `u32` handles to values.
#[derive(Debug, Clone)]
pub(crate) struct RepTable<T> {
    next_rep: u32,
    entries: std::collections::BTreeMap<u32, T>,
}

impl<T> Default for RepTable<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> RepTable<T> {
    pub(crate) fn new() -> Self {
        Self {
            next_rep: 1,
            entries: std::collections::BTreeMap::new(),
        }
    }

    pub(crate) fn insert(&mut self, value: T) -> u32 {
        let mut rep = self.next_rep.max(1);
        while self.entries.contains_key(&rep) {
            rep = rep.wrapping_add(1).max(1);
        }
        self.next_rep = rep.wrapping_add(1).max(1);
        self.entries.insert(rep, value);
        rep
    }

    pub(crate) fn get(&self, rep: u32) -> Option<&T> {
        self.entries.get(&rep)
    }

    pub(crate) fn get_mut(&mut self, rep: u32) -> Option<&mut T> {
        self.entries.get_mut(&rep)
    }

    pub(crate) fn remove(&mut self, rep: u32) -> Option<T> {
        self.entries.remove(&rep)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Wake;

    struct CountingWaker(AtomicUsize);
    impl Wake for CountingWaker {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn det_wasi_exit_formats_code() {
        assert_eq!(DetWasiExit(42).to_string(), "wasi:cli/exit(42)");
    }

    #[test]
    fn wasi_component_guard_bytes_matches_platform_policy() {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        assert_eq!(wasi_component_guard_bytes(), 64 * 1024);
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        assert_eq!(wasi_component_guard_bytes(), 0);
    }

    #[test]
    fn build_wasi_component_engine_succeeds() {
        assert!(build_wasi_component_engine().is_ok());
    }

    #[test]
    fn yield_once_pends_exactly_once_then_completes() {
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        let mut fut = YieldOnce::new();
        let mut pinned = Pin::new(&mut fut);
        assert_eq!(pinned.as_mut().poll(&mut cx), Poll::Pending);
        assert_eq!(pinned.as_mut().poll(&mut cx), Poll::Ready(()));
    }

    #[test]
    fn cluster_shared_wakes_and_drains_p3_wakers() {
        let mut shared = ClusterShared::new(SimTimeNs::ZERO, DetSocketHub::new());
        let counter = Arc::new(CountingWaker(AtomicUsize::new(0)));
        shared.p3_wakers.push(Waker::from(Arc::clone(&counter)));
        shared.p3_wakers.push(Waker::from(Arc::clone(&counter)));
        shared.wake_all_p3();
        assert_eq!(counter.0.load(Ordering::SeqCst), 2);
        assert!(shared.p3_wakers.is_empty());
    }

    #[test]
    fn synthesize_fuzz_faults_is_deterministic_sorted_and_non_self_linking() {
        let nodes = vec![
            (NodeId(0), vec!["server".into()]),
            (NodeId(1), vec!["client".into()]),
            (NodeId(2), vec!["peer".into()]),
        ];
        assert!(synthesize_fuzz_faults(Seed64(1), &nodes, 0, 100).is_empty());
        assert!(synthesize_fuzz_faults(Seed64(1), &[], 5, 100).is_empty());

        let f1 = synthesize_fuzz_faults(Seed64(777), &nodes, 12, 200);
        let f2 = synthesize_fuzz_faults(Seed64(777), &nodes, 12, 200);
        assert_eq!(f1, f2);
        assert!(f1.len() >= 12);
        for pair in f1.windows(2) {
            assert!(pair[0].at_ns() <= pair[1].at_ns());
        }
        for f in &f1 {
            if let WasiClusterFault::LinkPartition { src, dst, .. } = f {
                assert_ne!(src, dst);
            }
        }
    }

    #[test]
    fn sort_cluster_faults_orders_stably_by_timestamp_and_defaults_hold() {
        let cfg = DetWasiConfig::default();
        assert_eq!(cfg.fuel_budget, 50_000_000);
        assert_eq!(cfg.max_memory_bytes, 64 * 1024 * 1024);
        let mut faults = vec![
            WasiClusterFault::InjectNextSyncEio {
                at_ms: 50,
                node: NodeId(0),
            },
            WasiClusterFault::SetDiskQuota {
                at_ms: 10,
                node: NodeId(1),
                max_bytes: Some(1024),
            },
            WasiClusterFault::PartitionNode {
                at_ms: 10,
                node: NodeId(0),
                isolated: true,
            },
        ];
        sort_cluster_faults(&mut faults);
        assert_eq!(faults[0].at_ns(), 10_000_000);
        assert!(matches!(faults[0], WasiClusterFault::SetDiskQuota { .. }));
        assert!(matches!(faults[1], WasiClusterFault::PartitionNode { .. }));
        assert_eq!(faults[2].at_ns(), 50_000_000);
    }

    #[test]
    fn clock_skew_and_drift_roundtrip_monotonically() {
        // Zero skew/drift is exact identity.
        assert_eq!(apply_monotonic_drift(1_000_000, 0, 0), 1_000_000);
        assert_eq!(local_monotonic_to_global_ns(1_000_000, 0, 0), 1_000_000);
        assert_eq!(
            apply_wall_clock_skew(5_000, 0, 0),
            DET_WALL_EPOCH_SECS * 1_000_000_000 + 5_000
        );

        // +5% fast clock (+50_000 ppm) reads 1050ms at global 1000ms.
        let fast = apply_monotonic_drift(1_000_000_000, 0, 50_000);
        assert_eq!(fast, 1_050_000_000);
        // Inverse maps local 1050ms back to global 1000ms.
        let g = local_monotonic_to_global_ns(1_050_000_000, 0, 50_000);
        assert_eq!(g, 1_000_000_000);
        assert!(apply_monotonic_drift(g, 0, 50_000) >= 1_050_000_000);

        // -10% slow clock (-100_000 ppm) reads 900ms at global 1000ms.
        assert_eq!(
            apply_monotonic_drift(1_000_000_000, 0, -100_000),
            900_000_000
        );
        // Negative wall-clock offset shifts below DET_WALL_EPOCH_SECS cleanly without clamping to 0.
        let wall_neg = apply_wall_clock_skew(0, -500_000_000, 0);
        assert_eq!(wall_neg, DET_WALL_EPOCH_SECS * 1_000_000_000 - 500_000_000);
    }

    #[test]
    fn parse_wasi_property_markers_extracts_always_sometimes_and_unreachable() {
        let stdout = b"DETWASM_ALWAYS inv_ok 1\nDETWASM_ALWAYS lease_exclusive 0\nDETWASM_SOMETIMES recovery 1\n";
        let stderr = b"DETWASM_UNREACHABLE corrupt_wal\n";
        let rep = parse_wasi_property_markers(stdout, stderr);
        assert_eq!(rep.always_violations, vec!["lease_exclusive"]);
        assert_eq!(rep.sometimes_hits, vec!["recovery"]);
        assert_eq!(rep.unreachable_hits, vec!["corrupt_wal"]);
    }

    #[test]
    fn parse_wasi_property_markers_and_cluster_trace_include_guidance_and_faults() {
        let stdout = b"DETWASM_GUIDE_NUM gap 42\nDETWASM_GUIDE_BOOL quorum 3\n";
        let rep = parse_wasi_property_markers(stdout, b"");
        assert_eq!(rep.guidance_numeric, vec![("gap".to_string(), 42)]);
        assert_eq!(rep.guidance_bool, vec![("quorum".to_string(), 3)]);

        let faults = vec![
            WasiClusterFault::PartitionNode {
                at_ms: 10,
                node: NodeId(0),
                isolated: true,
            },
            WasiClusterFault::PowerLossCrash {
                at_ms: 20,
                node: NodeId(1),
                disk_cfg: DiskFaultConfig::default(),
                restart_args: Some(vec!["recover".into()]),
            },
        ];
        let trace = build_wasi_cluster_trace(&faults, &[], PageHash([7u8; 32]));
        assert_eq!(trace.len(), 3);
        assert_eq!(trace[0].event_kind, trace_kind::PARTITION_ON);
        assert_eq!(trace[1].event_kind, trace_kind::NODE_CRASH);
        assert_eq!(trace[2].event_kind, trace_kind::NODE_RESTART);
    }

    #[test]
    fn synthesize_fuzz_faults_samples_storage_and_clog_faults() {
        let mut saw_eio = false;
        let mut saw_quota = false;
        let mut saw_clog = false;
        for s in 0..32u64 {
            let nodes = vec![
                (NodeId(0), vec![]),
                (NodeId(1), vec![]),
                (NodeId(2), vec![]),
            ];
            let faults = synthesize_fuzz_faults(Seed64(s + 100), &nodes, 12, 2_000);
            for f in faults {
                match f {
                    WasiClusterFault::InjectNextSyncEio { .. } => saw_eio = true,
                    WasiClusterFault::SetDiskQuota { .. } => saw_quota = true,
                    WasiClusterFault::ClogLink { .. } => saw_clog = true,
                    _ => {}
                }
            }
        }
        assert!(saw_eio && saw_quota && saw_clog);
    }

    #[test]
    fn normalize_restart_args_preserves_or_prepends_argv0_and_power_loss_defaults_disk_cfg() {
        let cur = vec!["app.wasm".to_string(), "workload".to_string()];
        assert_eq!(
            normalize_restart_args(&cur, vec!["recover".to_string()], None),
            vec!["app.wasm", "recover"]
        );
        assert_eq!(
            normalize_restart_args(
                &cur,
                vec!["app.wasm".to_string(), "recover".to_string()],
                None
            ),
            vec!["app.wasm", "recover"]
        );
        assert_eq!(
            normalize_restart_args(&cur, vec!["v2".to_string()], Some("app_v2.wasm")),
            vec!["app_v2.wasm", "v2"]
        );
    }

    #[test]
    fn wipe_disk_and_upgrade_node_trace_and_timestamp() {
        let wipe = WasiClusterFault::WipeDisk {
            at_ms: 25,
            node: NodeId(1),
            restart_args: Some(vec!["guest.wasm".to_string()]),
        };
        assert_eq!(wipe.at_ns(), 25_000_000);

        let upgrade = WasiClusterFault::UpgradeNode {
            at_ms: 50,
            node: NodeId(2),
            new_wasm: "v2.wasm".to_string(),
            restart_args: None,
        };
        assert_eq!(upgrade.at_ns(), 50_000_000);

        let trace =
            build_wasi_cluster_trace(&[wipe, upgrade], &[], detwasm_types::PageHash([0u8; 32]));
        assert!(
            trace
                .iter()
                .any(|e| e.event_kind == trace_kind::NODE_CRASH && e.flags == 0xD15C_0000)
        );
        assert!(
            trace
                .iter()
                .any(|e| e.event_kind == trace_kind::NODE_RESTART && e.flags == 0xD15C_0001)
        );
        assert!(
            trace
                .iter()
                .any(|e| e.event_kind == trace_kind::NODE_CRASH && e.flags == 0x0B6D_0000)
        );
        assert!(
            trace
                .iter()
                .any(|e| e.event_kind == trace_kind::NODE_RESTART && e.flags == 0x0B6D_0001)
        );
    }

    #[test]
    fn wasi_property_markers_build_five_state_assertion_matrix() {
        let stdout = b"DETWASM_ALWAYS a_ok 1\nDETWASM_ALWAYS a_bad 0\nDETWASM_SOMETIMES s_hit 1\nDETWASM_SOMETIMES s_miss 0\nDETWASM_UNREACHABLE u_hit\n";
        let rep = parse_wasi_property_markers(stdout, b"");
        let m = rep.to_assertion_matrix(&["s_req"]);
        assert_eq!(m.counts_by_status(), (1, 1, 1, 2, 1));
    }
}
