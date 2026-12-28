#![deny(clippy::disallowed_types)]
//! Opt-in zero-Tokio localhost time-travel debugger (`detwasm studio`, gated behind `--features studio`).
//!
//! Security and performance guarantees:
//! - Binds strictly to `127.0.0.1`.
//! - Generates a 128-bit session token from OS entropy and enforces constant-time `?token=` checks.
//! - Confines artifact/Wasm paths strictly inside canonicalized `--workspace-root`.
//! - Decouples deterministic simulation onto a worker thread with a uniform-stride + Braid exponential-recency CoW checkpoint
//!   cache (`<= 512 MiB` budget) for `< 20 ms` interactive timeline scrubbing and 15 Hz RFC 6455
//!   WebSocket diff streaming.

use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use detwasm_sim::ChaosConfig;
use detwasm_types::{DetError, Seed64, trace_kind};
use serde::{Deserialize, Serialize};

use crate::exit_codes::{EXIT_PASS, to_exit_code};
use crate::triage::TriageTraceRow;

/// Embedded single-file ES2022 + SVG/Canvas Studio UI.
pub const STUDIO_UI_HTML: &str = include_str!("../studio_ui.html");

/// Default checkpoint cache ceiling (`512 MiB`).
pub const STUDIO_CHECKPOINT_BUDGET_BYTES: usize = 512 * 1024 * 1024;

/// Target WebSocket push cadence (`15 Hz` => ~66.6 ms per frame).
pub const STUDIO_FRAME_INTERVAL_MS: u64 = 67;

/// Hard ceiling on HTTP request-line length (`4 KiB`) to prevent unbounded memory DoS.
pub const STUDIO_MAX_REQUEST_LINE_BYTES: usize = 4 * 1024;

/// Hard ceiling on HTTP request header count.
pub const STUDIO_MAX_HEADER_COUNT: usize = 64;

/// Hard ceiling on cumulative HTTP request header bytes (`16 KiB`).
pub const STUDIO_MAX_TOTAL_HEADER_BYTES: usize = 16 * 1024;

/// Maximum concurrent HTTP/WebSocket client handler threads.
pub const STUDIO_MAX_CONCURRENT_CLIENTS: usize = 64;

/// Maximum number of concurrent simulation branches allowed in a Studio session.
pub const STUDIO_MAX_BRANCHES: usize = 16;

/// Hard ceiling on HTTP `POST`/`DELETE` JSON request body length (`16 KiB`).
pub const STUDIO_MAX_BODY_BYTES: usize = 16 * 1024;

/// Maximum number of differing 4 KiB pages returned in a single `/api/diff/memory` response.
pub const STUDIO_MEM_DIFF_MAX_PAGES: usize = 32;

/// Structured HTTP error returned by Studio worker commands with an exact HTTP status line.
#[derive(Debug, Clone)]
pub struct StudioApiError {
    /// HTTP status line (e.g. `"501 Not Implemented"`, `"400 Bad Request"`, `"409 Conflict"`).
    pub status: &'static str,
    /// Human-readable diagnostic message.
    pub message: String,
}

impl StudioApiError {
    /// Creates a `400 Bad Request` error.
    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: "400 Bad Request",
            message: msg.into(),
        }
    }
    /// Creates a `404 Not Found` error.
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: "404 Not Found",
            message: msg.into(),
        }
    }
    /// Creates a `409 Conflict` error.
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: "409 Conflict",
            message: msg.into(),
        }
    }
    /// Creates an honest `501 Not Implemented` error when a feature is unavailable in the active mode.
    pub fn not_implemented(msg: impl Into<String>) -> Self {
        Self {
            status: "501 Not Implemented",
            message: msg.into(),
        }
    }
    /// Creates a `500 Internal Server Error`.
    pub fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: "500 Internal Server Error",
            message: msg.into(),
        }
    }
}

/// Interactive fault injected by the user when forking a timeline branch in Studio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StudioInjectedFault {
    /// Isolate `node_id` from all peers immediately at the fork step.
    IsolateNode {
        /// Target node ID.
        node_id: u32,
    },
    /// Heal all active network partitions immediately at the fork step.
    HealAllPartitions,
    /// Crash `node_id` immediately with an optional deterministic restart delay in ms.
    CrashNode {
        /// Target node ID.
        node_id: u32,
        /// Delay before node incarnation + 1 reboots (ms).
        #[serde(default = "default_crash_restart_delay_ms")]
        restart_delay_ms: u64,
    },
}

fn default_crash_restart_delay_ms() -> u64 {
    50
}

/// Metadata describing a single timeline branch in Studio's branch DAG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioBranchInfo {
    /// Dense branch identifier (`0` = root branch).
    pub id: u32,
    /// Parent branch identifier (`None` for root).
    pub parent_id: Option<u32>,
    /// Simulation step at which this branch forked from `parent_id`.
    pub fork_step: u64,
    /// Human-readable branch label.
    pub label: String,
    /// Interactive faults injected on this branch.
    pub injected_faults: Vec<StudioInjectedFault>,
    /// Maximum scrubbed step reached on this branch.
    pub max_step: u64,
    /// Whether this branch is currently selected.
    pub active: bool,
}

/// Response payload for `GET /api/branches`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioBranchListResponse {
    /// Currently selected branch ID.
    pub active_branch: u32,
    /// All live branches in deterministic ID order.
    pub branches: Vec<StudioBranchInfo>,
}

/// Single 4 KiB page diff hunk inside [`StudioMemDiffResponse`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioMemPageDiff {
    /// Zero-based 4 KiB page index.
    pub page_index: usize,
    /// Byte offset of the page start in linear memory (`page_index * 4096`).
    pub byte_offset: usize,
    /// Byte offset of the first differing byte inside this page.
    pub first_diff_offset: usize,
    /// Length of the hex preview window (capped to 128 bytes per page for compact payloads).
    pub diff_len: usize,
    /// Lowercase hex preview of bytes in `(branch_a, step_a)`.
    pub before_hex: String,
    /// Lowercase hex preview of bytes in `(branch_b, step_b)`.
    pub after_hex: String,
}

/// Response payload for `GET /api/diff/memory`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioMemDiffResponse {
    /// Source branch ID (`A`).
    pub branch_a: u32,
    /// Source step (`A`).
    pub step_a: u64,
    /// Target branch ID (`B`).
    pub branch_b: u32,
    /// Target step (`B`).
    pub step_b: u64,
    /// Inspected node ID.
    pub node_id: u32,
    /// Total number of differing 4 KiB pages before capping.
    pub total_differing_pages: usize,
    /// `true` when `pages` was capped at [`STUDIO_MEM_DIFF_MAX_PAGES`].
    pub truncated: bool,
    /// Bounded list of differing page hunks.
    pub pages: Vec<StudioMemPageDiff>,
    /// Number of differing Wasm mutable globals on `node_id`.
    pub global_diffs: usize,
}

/// Response payload for `GET /api/diff/vfs`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioVfsDiffResponse {
    /// Source step (`A`).
    pub step_a: u64,
    /// Target step (`B`).
    pub step_b: u64,
    /// Inspected node ID.
    pub node_id: u32,
    /// Bounded deterministic VFS diff between the two snapshots.
    pub diff: detwasm_runtime::DetVfsDiff,
}

/// Compact per-node CoW linear-memory and Wasm global diff summary for Studio inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudioNodeMemDiff {
    /// Zero-based node ID.
    pub node_id: u32,
    /// Number of 4 KiB linear-memory pages differing from the prior checkpoint.
    pub differing_pages: usize,
    /// First differing byte offset inside linear memory, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first_diff_offset: Option<usize>,
    /// Number of Wasm mutable globals whose values changed since the prior checkpoint.
    pub global_diffs: usize,
}

/// Snapshot frame returned by `/api/state` and `/api/scrub`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioFrame {
    /// Current scrubbed simulation step.
    pub step: u64,
    /// Configured maximum simulation steps.
    pub max_steps: u64,
    /// Number of nodes in the cluster.
    pub num_nodes: u32,
    /// Current virtual timestamp in nanoseconds.
    pub sim_time_ns: u64,
    /// Hex-encoded cluster Merkle root at `step`.
    pub merkle_root: String,
    /// Number of recorded faults up to `step`.
    pub fault_count: usize,
    /// Number of invariant violations up to `step`.
    pub violation_count: usize,
    /// First violation message if any.
    pub violation_message: Option<String>,
    /// Number of CoW checkpoints currently held in the bounded cache.
    pub checkpoints_cached: usize,
    /// Measured scrub latency in microseconds.
    pub scrub_latency_us: u64,
    /// Recent trace events up to `step` (bounded to 32 rows).
    pub recent_events: Vec<TriageTraceRow>,
    /// Per-node CoW linear-memory and Wasm global diffs relative to the closest earlier checkpoint.
    #[serde(default)]
    pub memory_diffs: Vec<StudioNodeMemDiff>,
}

/// 15 Hz RFC 6455 WebSocket incremental delta frame pushed over `/ws`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioWsDelta {
    /// Frame mode: `"full"` on initial sync or backward scrub, `"delta"` on forward progress, `"heartbeat"` when idle.
    pub frame_type: String,
    /// Monotonic watchdog heartbeat sequence number.
    pub heartbeat_seq: u64,
    /// Previous step transmitted on this WebSocket connection, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_step: Option<u64>,
    /// Current scrubbed simulation step.
    pub step: u64,
    /// Configured maximum simulation steps.
    pub max_steps: u64,
    /// Number of nodes in the cluster.
    pub num_nodes: u32,
    /// Current virtual timestamp in nanoseconds.
    pub sim_time_ns: u64,
    /// Hex-encoded cluster Merkle root at `step`.
    pub merkle_root: String,
    /// Number of recorded faults up to `step`.
    pub fault_count: usize,
    /// Number of invariant violations up to `step`.
    pub violation_count: usize,
    /// First violation message if any.
    pub violation_message: Option<String>,
    /// Number of CoW checkpoints currently held in the bounded cache.
    pub checkpoints_cached: usize,
    /// Measured scrub latency in microseconds.
    pub scrub_latency_us: u64,
    /// Incremental trace events (only rows with `seq_id > prev_seq_id` on `"delta"` frames).
    pub delta_events: Vec<TriageTraceRow>,
    /// Per-node CoW linear-memory and global diffs relative to the closest earlier checkpoint.
    #[serde(default)]
    pub memory_diffs: Vec<StudioNodeMemDiff>,
}

/// Lightweight 1 Hz WebSocket heartbeat payload (avoids cloning full frames & memory diffs).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StudioWsHeartbeat {
    /// Always `"heartbeat"`.
    pub frame_type: String,
    /// Per-connection monotonic heartbeat sequence number.
    pub heartbeat_seq: u64,
    /// Current simulation step.
    pub step: u64,
    /// Current virtual timestamp in nanoseconds.
    pub sim_time_ns: u64,
}

impl StudioWsDelta {
    /// Builds an incremental `"delta"` or `"full"` WebSocket message from `frame` and the
    /// connection's previously transmitted `(prev_step, prev_seq_id)`.
    pub fn from_frame(
        frame: &StudioFrame,
        prev_step: Option<u64>,
        prev_seq_id: Option<u64>,
        heartbeat_seq: u64,
    ) -> Self {
        let is_forward_delta = prev_step.is_some_and(|ps| frame.step > ps);
        let (frame_type, delta_events) = if is_forward_delta {
            let only_new: Vec<TriageTraceRow> = frame
                .recent_events
                .iter()
                .filter(|ev| prev_seq_id.is_none_or(|cutoff| ev.seq_id > cutoff))
                .cloned()
                .collect();
            ("delta".to_string(), only_new)
        } else {
            ("full".to_string(), frame.recent_events.clone())
        };
        Self {
            frame_type,
            heartbeat_seq,
            prev_step,
            step: frame.step,
            max_steps: frame.max_steps,
            num_nodes: frame.num_nodes,
            sim_time_ns: frame.sim_time_ns,
            merkle_root: frame.merkle_root.clone(),
            fault_count: frame.fault_count,
            violation_count: frame.violation_count,
            violation_message: frame.violation_message.clone(),
            checkpoints_cached: frame.checkpoints_cached,
            scrub_latency_us: frame.scrub_latency_us,
            delta_events,
            memory_diffs: frame.memory_diffs.clone(),
        }
    }
}

/// Fills `buf` from the operating system CSPRNG (`/dev/urandom` on Unix, `BCryptGenRandom` on Windows).
pub(super) fn fill_os_random(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(buf))
            .is_ok()
    }
    #[cfg(windows)]
    {
        #[link(name = "bcrypt")]
        unsafe extern "system" {
            fn BCryptGenRandom(
                h_algorithm: *mut core::ffi::c_void,
                pb_buffer: *mut u8,
                cb_buffer: u32,
                dw_flags: u32,
            ) -> i32;
        }
        const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;
        let Ok(len) = u32::try_from(buf.len()) else {
            return false;
        };
        // SAFETY: `buf.as_mut_ptr()` is valid for `len` writable bytes; null algorithm handle
        // with `BCRYPT_USE_SYSTEM_PREFERRED_RNG` invokes the Windows kernel CSPRNG.
        let status = unsafe {
            BCryptGenRandom(
                core::ptr::null_mut(),
                buf.as_mut_ptr(),
                len,
                BCRYPT_USE_SYSTEM_PREFERRED_RNG,
            )
        };
        status >= 0
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = buf;
        false
    }
}

mod engine;
mod http_ws;

pub use engine::StudioTimelineEngine;
use engine::{WorkerCommand, run_studio_worker};
pub use http_ws::{generate_session_token, validate_workspace_path, verify_token, ws_accept_key};
use http_ws::{handle_client, try_acquire_client_slot, write_http_response};

#[cfg(test)]
mod tests;

/// Target execution mode for `detwasm studio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StudioMode {
    /// Auto-detect from target file: `.json` -> WASI cluster manifest, `wasi_snapshot_preview1` import -> WASI P1, else core actor.
    #[default]
    Auto,
    /// Core deterministic Wasm actor cluster (`SimCluster<WasmActorNode>` with CoW checkpoints).
    Actor,
    /// Single-node deterministic WASI Preview 1 (`wasm32-wasip1`) module with event-level scrubbing.
    Wasip1,
    /// Multi-node WASI Preview 2 / Preview 3 cluster manifest (`.json`) with event-level scrubbing.
    WasiManifest,
}

/// Parses a CLI `--mode` string into a [`StudioMode`].
pub fn parse_studio_mode(raw: &str) -> Result<StudioMode, DetError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "auto" => Ok(StudioMode::Auto),
        "actor" => Ok(StudioMode::Actor),
        "wasip1" | "p1" => Ok(StudioMode::Wasip1),
        "wasi-manifest" | "manifest" | "cluster" | "wasip2" | "wasip3" => {
            Ok(StudioMode::WasiManifest)
        }
        other => Err(DetError::Simulation(format!(
            "invalid --mode `{other}` (expected auto, actor, wasip1, or wasi-manifest)"
        ))),
    }
}

/// Inspects a target file path and bytes to determine its [`StudioMode`].
pub fn detect_studio_mode(path: &Path, bytes: &[u8]) -> StudioMode {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
    {
        return StudioMode::WasiManifest;
    }
    for payload in wasmparser::Parser::new(0).parse_all(bytes) {
        if let Ok(wasmparser::Payload::ImportSection(reader)) = payload {
            for import in reader.into_imports().flatten() {
                if import.module == "wasi_snapshot_preview1" {
                    return StudioMode::Wasip1;
                }
            }
        }
    }
    StudioMode::Actor
}

pub(super) fn is_fault_trace_kind(kind: u16) -> bool {
    matches!(
        kind,
        trace_kind::PARTITION_ON
            | trace_kind::NODE_CRASH
            | trace_kind::MSG_DROPPED
            | trace_kind::GUEST_TRAP
            | trace_kind::FUEL_EXHAUSTED
            | trace_kind::BAILOUT_1202
    )
}

/// Configuration for launching `detwasm studio`.
pub struct StudioConfig {
    /// Guest core Wasm binary to inspect and scrub.
    pub wasm: PathBuf,
    /// Workspace root directory confining all file accesses.
    pub workspace_root: PathBuf,
    /// Optional deterministic root seed override (defaults to `1` for actor/WASI P1; preserves manifest seed when `None`).
    pub seed: Option<u64>,
    /// Number of nodes in the cluster.
    pub nodes: u32,
    /// Guest bug mode.
    pub bug_mode: i32,
    /// Timeline horizon in steps.
    pub steps: u64,
    /// Localhost TCP port (`0` selects an ephemeral port).
    pub port: u16,
    /// Per-actor linear memory limit in bytes.
    pub max_memory_bytes: usize,
    /// Optional explicit `--mem-limit-mib` override for WASI manifest execution.
    pub mem_limit_override_bytes: Option<usize>,
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    pub scheduler: String,
    /// PCTCP bug depth when `scheduler == "pctcp"`.
    pub pctcp_depth: usize,
    /// Studio mode (`auto`, `actor`, `wasip1`, or `wasi-manifest`).
    pub mode: String,
    /// Optional WASI version override (`p2` or `p3`) for `wasi-manifest` mode.
    pub wasi_version: Option<String>,
}

/// Returns non-default simulation flags in [`StudioConfig`] that have no effect in `mode`.
pub fn ignored_studio_flags(mode: StudioMode, cfg: &StudioConfig) -> Vec<&'static str> {
    let mut ignored = Vec::new();
    match mode {
        StudioMode::Actor => {
            if cfg.wasi_version.is_some() {
                ignored.push("--wasi-version");
            }
        }
        StudioMode::Wasip1 => {
            if cfg.nodes != 3 {
                ignored.push("--nodes");
            }
            if cfg.bug_mode != 1 {
                ignored.push("--bug-mode");
            }
            if cfg.steps != 400 {
                ignored.push("--steps");
            }
            if !cfg.scheduler.eq_ignore_ascii_case("fifo") {
                ignored.push("--scheduler");
            }
            if cfg.pctcp_depth != 3 {
                ignored.push("--pctcp-depth");
            }
            if cfg.wasi_version.is_some() {
                ignored.push("--wasi-version");
            }
        }
        StudioMode::WasiManifest => {
            if cfg.nodes != 3 {
                ignored.push("--nodes");
            }
            if cfg.bug_mode != 1 {
                ignored.push("--bug-mode");
            }
            if cfg.steps != 400 {
                ignored.push("--steps");
            }
            if !cfg.scheduler.eq_ignore_ascii_case("fifo") {
                ignored.push("--scheduler");
            }
            if cfg.pctcp_depth != 3 {
                ignored.push("--pctcp-depth");
            }
        }
        StudioMode::Auto => {}
    }
    ignored
}

/// Starts the localhost `detwasm studio` server and blocks until terminated.
pub fn run_studio(cfg: StudioConfig) -> Result<ExitCode, DetError> {
    let safe_wasm = validate_workspace_path(&cfg.workspace_root, &cfg.wasm)?;
    let requested_mode = parse_studio_mode(&cfg.mode)?;
    let wasm_bytes = std::fs::read(&safe_wasm)?;
    let effective_mode = match requested_mode {
        StudioMode::Auto => detect_studio_mode(&safe_wasm, &wasm_bytes),
        explicit => explicit,
    };
    let ignored_flags = ignored_studio_flags(effective_mode, &cfg);
    if !ignored_flags.is_empty() {
        eprintln!(
            "warning: detwasm studio ({effective_mode:?} mode) ignores non-default flags: {}",
            ignored_flags.join(", ")
        );
    }
    let mut engine = match effective_mode {
        StudioMode::Actor => {
            let chaos = ChaosConfig {
                scheduler: crate::parse_scheduler_mode(&cfg.scheduler, cfg.pctcp_depth)?,
                ..ChaosConfig::default()
            };
            StudioTimelineEngine::new_with_chaos(
                &wasm_bytes,
                Seed64(cfg.seed.unwrap_or(1)),
                cfg.nodes,
                cfg.bug_mode,
                cfg.steps,
                cfg.max_memory_bytes,
                chaos,
            )?
        }
        StudioMode::Wasip1 => StudioTimelineEngine::from_wasip1(
            &wasm_bytes,
            Seed64(cfg.seed.unwrap_or(1)),
            cfg.max_memory_bytes,
        )?,
        StudioMode::WasiManifest => StudioTimelineEngine::from_wasi_manifest(
            &safe_wasm,
            &cfg.workspace_root,
            cfg.seed,
            cfg.wasi_version.as_deref(),
            cfg.mem_limit_override_bytes,
        )?,
        StudioMode::Auto => unreachable!("auto mode resolved above"),
    };
    let initial_frame = engine.scrub(0)?;
    let latest_frame = Arc::new(Mutex::new(initial_frame));
    let token = generate_session_token();
    let shutdown = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind(("127.0.0.1", cfg.port))
        .map_err(|e| DetError::Simulation(format!("bind studio localhost: {e}")))?;
    let bound_addr = listener
        .local_addr()
        .map_err(|e| DetError::Simulation(format!("studio local_addr: {e}")))?;

    let (worker_tx, worker_rx) = mpsc::channel::<WorkerCommand>();
    let worker_latest = Arc::clone(&latest_frame);
    let worker_handle = std::thread::spawn(move || {
        run_studio_worker(engine, worker_rx, worker_latest);
    });

    println!("detwasm studio listening on http://{bound_addr}/?token={token}");
    println!("  workspace_root: {}", cfg.workspace_root.display());
    println!("  target: {}", safe_wasm.display());

    listener
        .set_nonblocking(true)
        .map_err(|e| DetError::Simulation(format!("studio set_nonblocking: {e}")))?;
    let active_clients = Arc::new(AtomicUsize::new(0));
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((mut conn, _)) => {
                let _ = conn.set_nonblocking(false);
                let Some(slot_guard) =
                    try_acquire_client_slot(&active_clients, STUDIO_MAX_CONCURRENT_CLIENTS)
                else {
                    let _ = write_http_response(
                        &mut conn,
                        "503 Service Unavailable",
                        "text/plain; charset=utf-8",
                        b"studio connection limit reached",
                    );
                    continue;
                };
                let tok = token.clone();
                let tx = worker_tx.clone();
                let lf = Arc::clone(&latest_frame);
                let sd = Arc::clone(&shutdown);
                std::thread::spawn(move || {
                    let _guard = slot_guard;
                    handle_client(conn, &tok, &tx, &lf, &sd);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(_) => break,
        }
    }

    shutdown.store(true, Ordering::Release);
    let _ = worker_tx.send(WorkerCommand::Shutdown);
    let _ = worker_handle.join();
    Ok(to_exit_code(EXIT_PASS))
}
