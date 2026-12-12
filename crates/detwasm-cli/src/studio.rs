#![deny(clippy::disallowed_types)]
//! Opt-in zero-Tokio localhost time-travel debugger (`detwasm studio`, gated behind `--features studio`).
//!
//! Security and performance guarantees:
//! - Binds strictly to `127.0.0.1`.
//! - Generates a 128-bit session token from OS entropy and enforces constant-time `?token=` checks.
//! - Confines artifact/Wasm paths strictly inside canonicalized `--workspace-root`.
//! - Decouples deterministic simulation onto a worker thread with a `Revolve`-guided CoW checkpoint
//!   cache (`<= 512 MiB` budget) for `< 20 ms` interactive timeline scrubbing and 15 Hz RFC 6455
//!   WebSocket diff streaming.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
#[allow(clippy::disallowed_types)]
use std::time::{Duration, Instant};

use detwasm_runtime::{DetEngineOptions, WasmActorBlueprint, WasmActorNode};
use detwasm_sim::{ChaosConfig, FaultTapeMode, SimCluster};
use detwasm_snap::{
    RevolveAction, braid_recency_keep_steps, diff_node_snapshots, revolve_reverse_schedule,
};
use detwasm_types::{DetError, Seed64, SnapshotId};
use serde::{Deserialize, Serialize};

use crate::actor::build_cluster_from_blueprint;
use crate::exit_codes::{EXIT_PASS, to_exit_code};
use crate::triage::TriageTraceRow;

/// Embedded single-file ES2022 + SVG/Canvas Studio UI.
pub const STUDIO_UI_HTML: &str = include_str!("studio_ui.html");

/// Default checkpoint cache ceiling (`512 MiB`).
pub const STUDIO_CHECKPOINT_BUDGET_BYTES: usize = 512 * 1024 * 1024;

/// Target WebSocket push cadence (`15 Hz` => ~66.6 ms per frame).
pub const STUDIO_FRAME_INTERVAL_MS: u64 = 67;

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
            let cutoff = prev_seq_id.unwrap_or(0);
            let only_new: Vec<TriageTraceRow> = frame
                .recent_events
                .iter()
                .filter(|ev| ev.seq_id > cutoff)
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

/// Generates a 128-bit lowercase hex session token from OS entropy (`/dev/urandom` on Unix).
pub fn generate_session_token() -> String {
    let mut raw = [0u8; 16];
    let filled = {
        #[cfg(unix)]
        {
            use std::io::Read;
            std::fs::File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut raw))
                .is_ok()
        }
        #[cfg(not(unix))]
        {
            false
        }
    };
    if !filled {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&std::process::id().to_le_bytes());
        let ptr_addr = (&raw as *const [u8; 16] as usize).to_le_bytes();
        hasher.update(&ptr_addr);
        #[allow(clippy::disallowed_types)]
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        hasher.update(&now.as_nanos().to_le_bytes());
        let digest = hasher.finalize();
        raw.copy_from_slice(&digest.as_bytes()[..16]);
    }
    crate::bytes_to_hex(&raw)
}

/// Constant-time token comparison to avoid timing leaks on `?token=`.
pub fn verify_token(provided: Option<&str>, expected: &str) -> bool {
    let Some(cand) = provided else {
        return false;
    };
    let a = cand.as_bytes();
    let b = expected.as_bytes();
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Canonicalizes `candidate` and rejects any path escaping `workspace_root`.
pub fn validate_workspace_path(
    workspace_root: &Path,
    candidate: &Path,
) -> Result<PathBuf, DetError> {
    let canon_root = std::fs::canonicalize(workspace_root).map_err(|e| {
        DetError::Simulation(format!(
            "invalid --workspace-root `{}`: {e}",
            workspace_root.display()
        ))
    })?;
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        canon_root.join(candidate)
    };
    let canon_target = std::fs::canonicalize(&joined).map_err(|e| {
        DetError::Simulation(format!(
            "cannot resolve target `{}` inside workspace root: {e}",
            candidate.display()
        ))
    })?;
    if !canon_target.starts_with(&canon_root) {
        return Err(DetError::Simulation(format!(
            "path traversal rejected: `{}` escapes workspace root `{}`",
            canon_target.display(),
            canon_root.display()
        )));
    }
    Ok(canon_target)
}

/// Pure-Rust SHA-1 (RFC 3174) used solely for RFC 6455 `Sec-WebSocket-Accept` handshakes.
fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let bit_len = (input.len() as u64).wrapping_mul(8);
    let mut msg = input.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` for a client `Sec-WebSocket-Key`.
pub fn ws_accept_key(client_key: &str) -> String {
    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut buf = String::with_capacity(client_key.len() + WS_GUID.len());
    buf.push_str(client_key.trim());
    buf.push_str(WS_GUID);
    base64_encode(&sha1_digest(buf.as_bytes()))
}

fn encode_ws_text_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(0x81); // FIN + text frame
    if payload.len() <= 125 {
        frame.push(payload.len() as u8);
    } else if payload.len() <= 65_535 {
        frame.push(126);
        frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        frame.push(127);
        frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    frame.extend_from_slice(payload);
    frame
}

/// CoW checkpoint-accelerated simulation timeline supporting `< 20 ms` scrubbing.
pub struct StudioTimelineEngine {
    cluster: SimCluster<WasmActorNode>,
    max_steps: u64,
    num_nodes: u32,
    checkpoints: BTreeMap<u64, SnapshotId>,
    lru_order: VecDeque<u64>,
    max_checkpoints: usize,
    checkpoint_stride: u64,
}

impl StudioTimelineEngine {
    /// Compiles `wasm_bytes`, seeds the simulation, and caches step-0 and `Revolve`-guided checkpoints.
    pub fn new(
        wasm_bytes: &[u8],
        seed: Seed64,
        num_nodes: u32,
        bug_mode: i32,
        max_steps: u64,
        max_memory_bytes: usize,
    ) -> Result<Self, DetError> {
        let blueprint =
            WasmActorBlueprint::compile(wasm_bytes, &DetEngineOptions::default(), false)?;
        let mut cluster = build_cluster_from_blueprint(
            &blueprint,
            seed,
            num_nodes,
            bug_mode,
            ChaosConfig::default(),
            FaultTapeMode::Record,
            max_memory_bytes,
        )?;
        cluster.enable_trace_recording(true);
        let (snap0, _) = cluster.snapshot(None)?;

        // Bound checkpoint slots within STUDIO_CHECKPOINT_BUDGET_BYTES (512 MiB) assuming
        // worst-case ~256 KiB delta per CoW snapshot (capped at 2048 slots).
        let max_checkpoints = (STUDIO_CHECKPOINT_BUDGET_BYTES / (256 * 1024)).clamp(16, 2048);
        let schedule = revolve_reverse_schedule(max_steps.max(1) as usize, max_checkpoints.min(32));
        let checkpoint_stride = schedule
            .iter()
            .find_map(|a| match a {
                RevolveAction::Advance { from_step, to_step } if to_step > from_step => {
                    Some((to_step - from_step) as u64)
                }
                _ => None,
            })
            .unwrap_or(16)
            .clamp(4, 32);

        let mut checkpoints = BTreeMap::new();
        checkpoints.insert(0, snap0);
        let mut lru_order = VecDeque::new();
        lru_order.push_back(0);

        Ok(Self {
            cluster,
            max_steps,
            num_nodes,
            checkpoints,
            lru_order,
            max_checkpoints,
            checkpoint_stride,
        })
    }

    /// Returns the total number of live snapshots currently retained in the underlying CoW store.
    pub fn live_snapshot_count(&self) -> usize {
        self.cluster.snapshots.len()
    }

    fn cache_checkpoint(&mut self, step: u64) -> Result<(), DetError> {
        if self.checkpoints.contains_key(&step) {
            return Ok(());
        }
        while self.checkpoints.len() >= self.max_checkpoints {
            let keep_set: BTreeSet<u64> = braid_recency_keep_steps(step, self.max_checkpoints)
                .into_iter()
                .collect();
            let evict_step = self
                .lru_order
                .iter()
                .copied()
                .find(|&s| s != 0 && !keep_set.contains(&s))
                .or_else(|| self.lru_order.iter().copied().find(|&s| s != 0));
            let Some(victim) = evict_step else {
                break;
            };
            if let Some(pos) = self.lru_order.iter().position(|&s| s == victim) {
                self.lru_order.remove(pos);
            }
            if let Some(evicted_sid) = self.checkpoints.remove(&victim) {
                // Reclaim underlying CoW PageTree + CasSlabArena pages immediately.
                self.cluster.release_snapshot(evicted_sid);
            }
        }
        let (sid, _) = self.cluster.snapshot(None)?;
        self.checkpoints.insert(step, sid);
        self.lru_order.push_back(step);
        Ok(())
    }

    fn compute_memory_diffs(
        &self,
        base_sid: SnapshotId,
        cur_sid: SnapshotId,
    ) -> Vec<StudioNodeMemDiff> {
        if base_sid == cur_sid {
            return Vec::new();
        }
        let (Some(snap_a), Some(snap_b)) = (
            self.cluster.snapshots.get(base_sid),
            self.cluster.snapshots.get(cur_sid),
        ) else {
            return Vec::new();
        };
        let mut diffs = Vec::new();
        for (na, nb) in snap_a.nodes.iter().zip(snap_b.nodes.iter()) {
            let d = diff_node_snapshots(na, nb, 4);
            if d.total_differing_pages > 0 || !d.global_diffs.is_empty() {
                diffs.push(StudioNodeMemDiff {
                    node_id: d.node_id.0,
                    differing_pages: d.total_differing_pages,
                    first_diff_offset: d.memory_diffs.first().map(|p| p.byte_offset),
                    global_diffs: d.global_diffs.len(),
                });
            }
        }
        diffs
    }

    /// Scrubs the timeline deterministically to `target_step`, restoring the closest CoW checkpoint `<= target_step`.
    pub fn scrub(&mut self, target_step: u64) -> Result<StudioFrame, DetError> {
        #[allow(clippy::disallowed_types)]
        let t0 = Instant::now();
        let clamped = target_step.min(self.max_steps);

        if clamped < self.cluster.steps_executed {
            if let Some((&_ckpt_step, &sid)) = self.checkpoints.range(..=clamped).next_back() {
                self.cluster.restore(sid)?;
            }
        } else if clamped > self.cluster.steps_executed
            && let Some((&ckpt_step, &sid)) = self.checkpoints.range(..=clamped).next_back()
            && ckpt_step > self.cluster.steps_executed
        {
            self.cluster.restore(sid)?;
        }

        while self.cluster.steps_executed < clamped {
            if !self.cluster.step_once()? {
                break;
            }
            if self
                .cluster
                .steps_executed
                .is_multiple_of(self.checkpoint_stride)
            {
                self.cache_checkpoint(self.cluster.steps_executed)?;
            }
        }

        let cur_step = self.cluster.steps_executed;
        let prev_ckpt_sid = self
            .checkpoints
            .range(..cur_step)
            .next_back()
            .or_else(|| self.checkpoints.get_key_value(&0))
            .map(|(_, &sid)| sid);

        // Reuse cached checkpoint snapshot when available; otherwise take a transient snapshot
        // to compute Merkle root + CoW memory diffs and release it immediately (zero leak).
        let (merkle, memory_diffs) = if let Some(&cached_sid) = self.checkpoints.get(&cur_step) {
            let h = self
                .cluster
                .snapshots
                .get(cached_sid)
                .map(|s| s.cluster_hash.to_hex())
                .unwrap_or_default();
            let diffs = prev_ckpt_sid
                .map(|base| self.compute_memory_diffs(base, cached_sid))
                .unwrap_or_default();
            (h, diffs)
        } else if let Ok((tmp_sid, _)) = self.cluster.snapshot(None) {
            let h = self
                .cluster
                .snapshots
                .get(tmp_sid)
                .map(|s| s.cluster_hash.to_hex())
                .unwrap_or_default();
            let diffs = prev_ckpt_sid
                .map(|base| self.compute_memory_diffs(base, tmp_sid))
                .unwrap_or_default();
            self.cluster.release_snapshot(tmp_sid);
            (h, diffs)
        } else {
            (String::new(), Vec::new())
        };

        let tail_start = self.cluster.trace_entries.len().saturating_sub(32);
        let recent_events = self.cluster.trace_entries[tail_start..]
            .iter()
            .map(TriageTraceRow::from_entry)
            .collect();

        Ok(StudioFrame {
            step: cur_step,
            max_steps: self.max_steps,
            num_nodes: self.num_nodes,
            sim_time_ns: self.cluster.now.0,
            merkle_root: merkle,
            fault_count: self.cluster.recorded_faults.len(),
            violation_count: self.cluster.violations.len(),
            violation_message: self
                .cluster
                .violations
                .first()
                .map(|v| format!("[{}] {}", v.kind, v.message)),
            checkpoints_cached: self.checkpoints.len(),
            scrub_latency_us: t0.elapsed().as_micros() as u64,
            recent_events,
            memory_diffs,
        })
    }
}

enum WorkerCommand {
    Scrub {
        step: u64,
        reply: mpsc::Sender<Result<StudioFrame, String>>,
    },
    Shutdown,
}

fn parse_query_param(target: &str, key: &str) -> Option<String> {
    let (_, query) = target.split_once('?')?;
    for pair in query.split('&') {
        let (k, v) = pair.split_once('=')?;
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.flush()
}

fn handle_client(
    mut stream: TcpStream,
    token: &str,
    worker_tx: &mpsc::Sender<WorkerCommand>,
    latest_frame: &Arc<Mutex<StudioFrame>>,
    shutdown: &Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() || request_line.is_empty() {
        return;
    }
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = write_http_response(&mut stream, "400 Bad Request", "text/plain", b"bad request");
        return;
    }
    let target = parts[1];
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let provided_token = parse_query_param(target, "token");
    if !verify_token(provided_token.as_deref(), token) {
        let _ = write_http_response(
            &mut stream,
            "401 Unauthorized",
            "text/plain; charset=utf-8",
            b"missing or invalid ?token=",
        );
        return;
    }

    let path = target.split('?').next().unwrap_or("/");
    if path == "/ws" {
        if let Some(ws_key) = headers.get("sec-websocket-key") {
            let accept = ws_accept_key(ws_key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(upgrade.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
            static WS_HEARTBEAT_COUNTER: AtomicU64 = AtomicU64::new(1);
            let mut last_sent_step: Option<u64> = None;
            let mut last_sent_seq_id: Option<u64> = None;
            let mut idle_ticks = 0u32;
            while !shutdown.load(Ordering::Relaxed) {
                let frame = latest_frame.lock().unwrap().clone();
                if last_sent_step != Some(frame.step) {
                    let hb = WS_HEARTBEAT_COUNTER.fetch_add(1, Ordering::Relaxed);
                    let delta =
                        StudioWsDelta::from_frame(&frame, last_sent_step, last_sent_seq_id, hb);
                    last_sent_step = Some(frame.step);
                    if let Some(last_ev) = frame.recent_events.last() {
                        last_sent_seq_id = Some(last_ev.seq_id);
                    }
                    idle_ticks = 0;
                    if let Ok(json) = serde_json::to_vec(&delta) {
                        let ws_bytes = encode_ws_text_frame(&json);
                        if stream.write_all(&ws_bytes).is_err() || stream.flush().is_err() {
                            break;
                        }
                    }
                } else {
                    idle_ticks = idle_ticks.saturating_add(1);
                    // Emit periodic 1 Hz watchdog heartbeat frames while connected & idle.
                    if idle_ticks >= 15 {
                        idle_ticks = 0;
                        let hb = WS_HEARTBEAT_COUNTER.fetch_add(1, Ordering::Relaxed);
                        let mut ping =
                            StudioWsDelta::from_frame(&frame, last_sent_step, last_sent_seq_id, hb);
                        ping.frame_type = "heartbeat".to_string();
                        ping.delta_events.clear();
                        if let Ok(json) = serde_json::to_vec(&ping) {
                            let ws_bytes = encode_ws_text_frame(&json);
                            if stream.write_all(&ws_bytes).is_err() || stream.flush().is_err() {
                                break;
                            }
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(STUDIO_FRAME_INTERVAL_MS));
            }
        } else {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"missing Sec-WebSocket-Key",
            );
        }
        return;
    }

    match path {
        "/" | "/index.html" => {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                STUDIO_UI_HTML.as_bytes(),
            );
        }
        "/api/state" => {
            let frame = latest_frame.lock().unwrap().clone();
            if let Ok(json) = serde_json::to_vec(&frame) {
                let _ = write_http_response(&mut stream, "200 OK", "application/json", &json);
            }
        }
        "/api/scrub" => {
            let step = parse_query_param(target, "step")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::Scrub {
                    step,
                    reply: reply_tx,
                })
                .is_ok()
                && let Ok(res) = reply_rx.recv_timeout(Duration::from_secs(5))
            {
                match res {
                    Ok(frame) => {
                        *latest_frame.lock().unwrap() = frame.clone();
                        if let Ok(json) = serde_json::to_vec(&frame) {
                            let _ = write_http_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                &json,
                            );
                        }
                    }
                    Err(msg) => {
                        let _ = write_http_response(
                            &mut stream,
                            "500 Internal Server Error",
                            "text/plain",
                            msg.as_bytes(),
                        );
                    }
                }
            }
        }
        _ => {
            let _ = write_http_response(&mut stream, "404 Not Found", "text/plain", b"not found");
        }
    }
}

/// Configuration for launching `detwasm studio`.
pub struct StudioConfig {
    /// Guest core Wasm binary to inspect and scrub.
    pub wasm: PathBuf,
    /// Workspace root directory confining all file accesses.
    pub workspace_root: PathBuf,
    /// Deterministic root seed.
    pub seed: u64,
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
}

/// Starts the localhost `detwasm studio` server and blocks until terminated.
pub fn run_studio(cfg: StudioConfig) -> Result<ExitCode, DetError> {
    let safe_wasm = validate_workspace_path(&cfg.workspace_root, &cfg.wasm)?;
    let wasm_bytes = std::fs::read(&safe_wasm)?;
    let mut engine = StudioTimelineEngine::new(
        &wasm_bytes,
        Seed64(cfg.seed),
        cfg.nodes,
        cfg.bug_mode,
        cfg.steps,
        cfg.max_memory_bytes,
    )?;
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
    let worker_handle = std::thread::spawn(move || {
        while let Ok(cmd) = worker_rx.recv() {
            match cmd {
                WorkerCommand::Scrub { step, reply } => {
                    let res = engine.scrub(step).map_err(|e| e.to_string());
                    let _ = reply.send(res);
                }
                WorkerCommand::Shutdown => break,
            }
        }
    });

    println!("detwasm studio listening on http://{bound_addr}/?token={token}");
    println!("  workspace_root: {}", cfg.workspace_root.display());
    println!("  target: {}", safe_wasm.display());

    for conn in listener.incoming().flatten() {
        let tok = token.clone();
        let tx = worker_tx.clone();
        let lf = Arc::clone(&latest_frame);
        let sd = Arc::clone(&shutdown);
        std::thread::spawn(move || handle_client(conn, &tok, &tx, &lf, &sd));
    }

    shutdown.store(true, Ordering::Relaxed);
    let _ = worker_tx.send(WorkerCommand::Shutdown);
    let _ = worker_handle.join();
    Ok(to_exit_code(EXIT_PASS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root")
            .to_path_buf()
    }

    #[test]
    fn rfc6455_websocket_accept_key_matches_spec_vector() {
        assert_eq!(
            ws_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn token_auth_and_workspace_root_confinement_are_enforced() {
        let tok = generate_session_token();
        assert_eq!(tok.len(), 32);
        assert!(verify_token(Some(&tok), &tok));
        assert!(!verify_token(None, &tok));
        assert!(!verify_token(
            Some("00000000000000000000000000000000"),
            &tok
        ));

        let root = workspace_root();
        let inside = validate_workspace_path(&root, Path::new("guests/kv_raft.wasm"));
        assert!(inside.is_ok());

        let escaped = validate_workspace_path(&root.join("guests"), Path::new("../Cargo.toml"));
        assert!(
            escaped.is_err(),
            "path escaping workspace root must be rejected"
        );
    }

    #[test]
    fn studio_timeline_scrub_and_http_token_gate_work_end_to_end() {
        let root = workspace_root();
        let wasm_bytes = std::fs::read(root.join("guests/kv_raft.wasm")).expect("read kv_raft");
        let mut engine =
            StudioTimelineEngine::new(&wasm_bytes, Seed64(3), 3, 1, 120, 16 * 1024 * 1024)
                .expect("init studio engine");

        // Warm forward to step 100 (populates Revolve-strided CoW checkpoints), then scrub back to 40.
        let f100 = engine.scrub(100).expect("scrub 100");
        assert_eq!(f100.step, 100);
        assert!(f100.checkpoints_cached >= 3);

        let f40 = engine.scrub(40).expect("scrub back to 40");
        assert_eq!(f40.step, 40);
        #[cfg(debug_assertions)]
        let max_scrub_us = 250_000;
        #[cfg(not(debug_assertions))]
        let max_scrub_us = 20_000;
        assert!(
            f40.scrub_latency_us < max_scrub_us,
            "interactive scrub took {}us (expected < {}us)",
            f40.scrub_latency_us,
            max_scrub_us
        );

        // Verify ZERO snapshot leaks across repeated back-and-forth scrubbing.
        let before_live = engine.live_snapshot_count();
        for step in [10u64, 55, 25, 85, 40, 100, 33, 77, 12, 40] {
            let _ = engine.scrub(step).expect("repeated scrub");
        }
        let after_live = engine.live_snapshot_count();
        assert!(
            after_live <= engine.checkpoints.len(),
            "Studio leaked snapshots: live={after_live} > cached={}",
            engine.checkpoints.len()
        );
        assert!(
            after_live <= before_live + 4,
            "Studio snapshot store grew unboundedly across scrubs: before={before_live} after={after_live}"
        );

        // Verify incremental delta WS framing distinguishes full vs forward-delta payloads.
        let f60 = engine.scrub(60).expect("scrub 60");
        let full_msg = StudioWsDelta::from_frame(&f40, None, None, 1);
        assert_eq!(full_msg.frame_type, "full");
        let prev_seq = f40.recent_events.last().map(|e| e.seq_id);
        let delta_msg = StudioWsDelta::from_frame(&f60, Some(40), prev_seq, 2);
        assert_eq!(delta_msg.frame_type, "delta");
        if let Some(cutoff) = prev_seq {
            assert!(delta_msg.delta_events.iter().all(|e| e.seq_id > cutoff));
        }

        // Verify HTTP server rejects missing/wrong token (401) and serves valid token (200).
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = generate_session_token();
        let latest = Arc::new(Mutex::new(f40));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<WorkerCommand>();
        let worker = std::thread::spawn(move || {
            while let Ok(cmd) = rx.recv() {
                match cmd {
                    WorkerCommand::Scrub { step, reply } => {
                        let _ = reply.send(engine.scrub(step).map_err(|e| e.to_string()));
                    }
                    WorkerCommand::Shutdown => break,
                }
            }
        });

        let tok_srv = token.clone();
        let latest_srv = Arc::clone(&latest);
        let sd_srv = Arc::clone(&shutdown);
        let tx_srv = tx.clone();
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                if let Ok((conn, _)) = listener.accept() {
                    handle_client(conn, &tok_srv, &tx_srv, &latest_srv, &sd_srv);
                }
            }
        });

        let send_req = |req: &str| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            s.write_all(req.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        };

        let unauth = send_req("GET /api/state HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

        let wrong = send_req("GET /api/state?token=deadbeef HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized"));

        let ok = send_req(&format!(
            "GET /api/scrub?step=50&token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("\"step\":50"));

        srv.join().unwrap();
        shutdown.store(true, Ordering::Relaxed);
        let _ = tx.send(WorkerCommand::Shutdown);
        worker.join().unwrap();
    }
}
