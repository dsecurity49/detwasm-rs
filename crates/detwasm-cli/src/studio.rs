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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
use std::time::{Duration, Instant};

use detwasm_runtime::{DetEngineOptions, WasmActorBlueprint, WasmActorNode};
use detwasm_sim::{ChaosConfig, FaultTapeMode, SimCluster};
use detwasm_snap::{braid_recency_keep_steps, diff_node_snapshots};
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

/// Hard ceiling on HTTP request-line length (`4 KiB`) to prevent unbounded memory DoS.
pub const STUDIO_MAX_REQUEST_LINE_BYTES: usize = 4 * 1024;

/// Hard ceiling on HTTP request header count.
pub const STUDIO_MAX_HEADER_COUNT: usize = 64;

/// Hard ceiling on cumulative HTTP request header bytes (`16 KiB`).
pub const STUDIO_MAX_TOTAL_HEADER_BYTES: usize = 16 * 1024;

/// Maximum concurrent HTTP/WebSocket client handler threads.
pub const STUDIO_MAX_CONCURRENT_CLIENTS: usize = 64;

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
fn fill_os_random(buf: &mut [u8]) -> bool {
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

/// Generates a 128-bit lowercase hex session token from OS CSPRNG entropy.
pub fn generate_session_token() -> String {
    static FALLBACK_NONCE: AtomicU64 = AtomicU64::new(1);
    let mut raw = [0u8; 16];
    if !fill_os_random(&mut raw) {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"detwasm-studio-token-fallback:");
        hasher.update(&std::process::id().to_le_bytes());
        hasher.update(&FALLBACK_NONCE.fetch_add(1, Ordering::Relaxed).to_le_bytes());
        let ptr_addr = (&raw as *const [u8; 16] as usize).to_le_bytes();
        hasher.update(&ptr_addr);
        #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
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

/// Validates that a client `Sec-WebSocket-Key` is canonical Base64 encoding exactly 16 bytes (RFC 6455 §4.1).
fn is_valid_ws_client_key(key: &str) -> bool {
    let bytes = key.trim().as_bytes();
    if bytes.len() != 24 || bytes[22] != b'=' || bytes[23] != b'=' {
        return false;
    }
    let valid_b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    if !bytes[..22].iter().all(|&b| valid_b64(b)) {
        return false;
    }
    // 16 bytes = 128 bits; 22 Base64 chars = 132 bits -> bottom 4 bits of char 21 must be zero.
    let last_val = match bytes[21] {
        b'A'..=b'Z' => bytes[21] - b'A',
        b'a'..=b'z' => bytes[21] - b'a' + 26,
        b'0'..=b'9' => bytes[21] - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return false,
    };
    (last_val & 0x0F) == 0
}

fn is_valid_ws_close_code(code: u16) -> bool {
    matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999)
}

/// Computes RFC 6455 `Sec-WebSocket-Accept` for a client `Sec-WebSocket-Key`.
pub fn ws_accept_key(client_key: &str) -> String {
    const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut buf = String::with_capacity(client_key.len() + WS_GUID.len());
    buf.push_str(client_key.trim());
    buf.push_str(WS_GUID);
    base64_encode(&sha1_digest(buf.as_bytes()))
}

const STUDIO_MAX_WS_CLIENT_PAYLOAD_BYTES: usize = 64 * 1024;

fn encode_ws_frame(first_byte: u8, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(payload.len() + 10);
    frame.push(first_byte);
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

fn encode_ws_text_frame(payload: &[u8]) -> Vec<u8> {
    encode_ws_frame(0x81, payload)
}

enum WsClientFrame {
    Ping(Vec<u8>),
    Close(Vec<u8>),
    Other,
    Timeout,
    Closed,
    ProtocolError,
}

/// Reads and unmasks a single RFC 6455 client WebSocket frame with bounded payload size.
fn try_parse_ws_client_frame(buf: &mut Vec<u8>) -> Option<WsClientFrame> {
    if buf.len() < 2 {
        return None;
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    // RFC 6455 §5.2: RSV1..RSV3 must be 0 when no extensions are negotiated.
    if (b0 & 0x70) != 0 {
        buf.clear();
        return Some(WsClientFrame::ProtocolError);
    }
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let len7 = (b1 & 0x7F) as u64;
    if !masked {
        buf.clear();
        return Some(WsClientFrame::ProtocolError);
    }
    let (header_len, payload_len) = match len7 {
        0..=125 => (2usize, len7 as usize),
        126 => {
            if buf.len() < 4 {
                return None;
            }
            let len16 = u16::from_be_bytes([buf[2], buf[3]]);
            if len16 < 126 {
                buf.clear();
                return Some(WsClientFrame::ProtocolError);
            }
            (4usize, len16 as usize)
        }
        127 => {
            if buf.len() < 10 {
                return None;
            }
            let len64 = u64::from_be_bytes([
                buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9],
            ]);
            if (len64 >> 63) != 0
                || len64 < 65_536
                || len64 > STUDIO_MAX_WS_CLIENT_PAYLOAD_BYTES as u64
            {
                buf.clear();
                return Some(WsClientFrame::ProtocolError);
            }
            (10usize, len64 as usize)
        }
        _ => {
            buf.clear();
            return Some(WsClientFrame::ProtocolError);
        }
    };
    let is_control = opcode >= 0x8;
    if is_control && (!fin || payload_len > 125) {
        buf.clear();
        return Some(WsClientFrame::ProtocolError);
    }
    if payload_len > STUDIO_MAX_WS_CLIENT_PAYLOAD_BYTES {
        buf.clear();
        return Some(WsClientFrame::ProtocolError);
    }
    let total_len = header_len + 4 + payload_len;
    if buf.len() < total_len {
        return None;
    }
    let mask = [
        buf[header_len],
        buf[header_len + 1],
        buf[header_len + 2],
        buf[header_len + 3],
    ];
    let mut payload = buf[header_len + 4..total_len].to_vec();
    buf.drain(..total_len);
    for (idx, byte) in payload.iter_mut().enumerate() {
        *byte ^= mask[idx & 3];
    }
    Some(match opcode {
        0x8 => {
            if payload.len() == 1 {
                return Some(WsClientFrame::ProtocolError);
            }
            if payload.len() >= 2 {
                let code = u16::from_be_bytes([payload[0], payload[1]]);
                if !is_valid_ws_close_code(code) || std::str::from_utf8(&payload[2..]).is_err() {
                    return Some(WsClientFrame::ProtocolError);
                }
            }
            WsClientFrame::Close(payload)
        }
        0x9 => WsClientFrame::Ping(payload),
        0x0 | 0x1 | 0x2 | 0xA => WsClientFrame::Other,
        _ => WsClientFrame::ProtocolError,
    })
}

fn read_ws_client_frame_buffered<R: std::io::Read>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> WsClientFrame {
    let max_frame_bytes = 14 + STUDIO_MAX_WS_CLIENT_PAYLOAD_BYTES;
    loop {
        if let Some(frame) = try_parse_ws_client_frame(pending) {
            return frame;
        }
        if pending.len() >= max_frame_bytes {
            pending.clear();
            return WsClientFrame::ProtocolError;
        }
        let mut tmp = [0u8; 2048];
        let want = tmp.len().min(max_frame_bytes - pending.len());
        match reader.read(&mut tmp[..want]) {
            Ok(0) => return WsClientFrame::Closed,
            Ok(n) => pending.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return WsClientFrame::Timeout;
            }
            Err(_) => return WsClientFrame::Closed,
        }
    }
}

#[cfg(test)]
fn read_ws_client_frame<R: std::io::Read>(reader: &mut R) -> WsClientFrame {
    let mut pending = Vec::new();
    read_ws_client_frame_buffered(reader, &mut pending)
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
        Self::new_with_chaos(
            wasm_bytes,
            seed,
            num_nodes,
            bug_mode,
            max_steps,
            max_memory_bytes,
            ChaosConfig::default(),
        )
    }

    /// Constructs a timeline engine with an explicit [`ChaosConfig`] (e.g. custom scheduler).
    pub fn new_with_chaos(
        wasm_bytes: &[u8],
        seed: Seed64,
        num_nodes: u32,
        bug_mode: i32,
        max_steps: u64,
        max_memory_bytes: usize,
        chaos: ChaosConfig,
    ) -> Result<Self, DetError> {
        let blueprint =
            WasmActorBlueprint::compile(wasm_bytes, &DetEngineOptions::default(), false)?;
        let mut cluster = build_cluster_from_blueprint(
            &blueprint,
            seed,
            num_nodes,
            bug_mode,
            chaos,
            FaultTapeMode::Record,
            max_memory_bytes,
        )?;
        cluster.enable_trace_recording(true);
        let (snap0, _) = cluster.snapshot(None)?;
        cluster.snapshots.retain(snap0);

        // Bound checkpoint slots within STUDIO_CHECKPOINT_BUDGET_BYTES (512 MiB) assuming
        // worst-case ~256 KiB delta per CoW snapshot (capped at 2048 slots).
        let max_checkpoints = (STUDIO_CHECKPOINT_BUDGET_BYTES / (256 * 1024)).clamp(16, 2048);
        let stride_budget = (max_checkpoints.min(32) as u64).max(1);
        let checkpoint_stride = (max_steps.max(1) / stride_budget).max(1).clamp(4, 32);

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

    fn touch_lru(&mut self, step: u64) {
        if let Some(pos) = self.lru_order.iter().position(|&s| s == step) {
            self.lru_order.remove(pos);
            self.lru_order.push_back(step);
        }
    }

    fn cache_checkpoint(&mut self, step: u64) -> Result<(), DetError> {
        if self.checkpoints.contains_key(&step) {
            self.touch_lru(step);
            return Ok(());
        }
        let stride = self.checkpoint_stride.max(1);
        while self.checkpoints.len() >= self.max_checkpoints {
            // Map Braid exponential-recency indices onto the actual checkpoint stride grid
            // so kept milestones align with `step % checkpoint_stride == 0`.
            let stride_idx = step / stride;
            let keep_set: BTreeSet<u64> =
                braid_recency_keep_steps(stride_idx, self.max_checkpoints)
                    .into_iter()
                    .map(|k| k.saturating_mul(stride))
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
                // Release both Studio's retain pin and the creation ref so pages reclaim immediately.
                self.cluster.snapshots.release(evicted_sid);
                self.cluster.release_snapshot(evicted_sid);
            }
        }
        let (sid, _) = self.cluster.snapshot(None)?;
        self.cluster.snapshots.retain(sid);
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
        #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
        let t0 = Instant::now();
        let clamped = target_step.min(self.max_steps);

        if clamped < self.cluster.steps_executed {
            if let Some((&ckpt_step, &sid)) = self.checkpoints.range(..=clamped).next_back() {
                self.cluster.restore(sid)?;
                self.touch_lru(ckpt_step);
            }
        } else if clamped > self.cluster.steps_executed
            && let Some((&ckpt_step, &sid)) = self.checkpoints.range(..=clamped).next_back()
            && ckpt_step > self.cluster.steps_executed
        {
            self.cluster.restore(sid)?;
            self.touch_lru(ckpt_step);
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
            self.touch_lru(cur_step);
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

impl Drop for StudioTimelineEngine {
    fn drop(&mut self) {
        for (_, sid) in std::mem::take(&mut self.checkpoints) {
            self.cluster.snapshots.release(sid);
            self.cluster.release_snapshot(sid);
        }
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
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        if k == key {
            return Some(v.to_string());
        }
    }
    None
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim().to_ascii_lowercase();
    if let Some(rest) = h.strip_prefix('[') {
        let Some((addr, after)) = rest.split_once(']') else {
            return false;
        };
        if !after.is_empty() {
            let Some(port_str) = after.strip_prefix(':') else {
                return false;
            };
            if port_str.is_empty() || port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        return addr == "::1";
    }
    let (host_only, port_opt) = match h.split_once(':') {
        Some((host_part, port_part)) => (host_part, Some(port_part)),
        None => (h.as_str(), None),
    };
    if let Some(port_str) = port_opt
        && (port_str.is_empty() || port_str.parse::<u16>().is_err())
    {
        return false;
    }
    matches!(host_only, "127.0.0.1" | "localhost")
}

fn is_loopback_origin(origin: &str) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    let rest = o
        .strip_prefix("http://")
        .or_else(|| o.strip_prefix("https://"))
        .unwrap_or("");
    let authority = rest.split('/').next().unwrap_or("");
    !authority.is_empty() && is_loopback_host(authority)
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    use std::fmt::Write as _;
    let mut header = String::with_capacity(160);
    let _ = write!(
        header,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let mut frame = Vec::with_capacity(header.len() + body.len());
    frame.extend_from_slice(header.as_bytes());
    frame.extend_from_slice(body);
    stream.write_all(&frame)?;
    stream.flush()?;
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

fn drain_unread_nonblocking(stream: &mut TcpStream) {
    use std::io::Read as _;
    let _ = stream.set_nonblocking(true);
    let mut scratch = [0u8; 4096];
    let mut drained = 0usize;
    while drained < 64 * 1024 {
        match stream.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(n) => drained += n,
        }
    }
}

enum BoundedLineResult {
    Line(String),
    Eof,
    TooLong,
    IoErr,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> BoundedLineResult {
    let mut buf = Vec::with_capacity(max_bytes.min(256));
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(_) => return BoundedLineResult::IoErr,
        };
        if available.is_empty() {
            if buf.is_empty() {
                return BoundedLineResult::Eof;
            }
            return BoundedLineResult::Line(String::from_utf8_lossy(&buf).into_owned());
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return BoundedLineResult::TooLong;
            }
            buf.extend_from_slice(&available[..take]);
            reader.consume(take);
            return BoundedLineResult::Line(String::from_utf8_lossy(&buf).into_owned());
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return BoundedLineResult::TooLong;
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

struct ClientSlotGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_client_slot(
    active: &Arc<AtomicUsize>,
    max_clients: usize,
) -> Option<ClientSlotGuard> {
    let mut cur = active.load(Ordering::Acquire);
    while cur < max_clients {
        match active.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => {
                return Some(ClientSlotGuard {
                    active: Arc::clone(active),
                });
            }
            Err(observed) => cur = observed,
        }
    }
    None
}

const STUDIO_SCRUB_TIMEOUT: Duration = Duration::from_secs(5);

fn handle_client(
    stream: TcpStream,
    token: &str,
    worker_tx: &mpsc::Sender<WorkerCommand>,
    latest_frame: &Arc<Mutex<StudioFrame>>,
    shutdown: &Arc<AtomicBool>,
) {
    handle_client_with_timeout(
        stream,
        token,
        worker_tx,
        latest_frame,
        shutdown,
        STUDIO_SCRUB_TIMEOUT,
    );
}

fn handle_client_with_timeout(
    mut stream: TcpStream,
    token: &str,
    worker_tx: &mpsc::Sender<WorkerCommand>,
    latest_frame: &Arc<Mutex<StudioFrame>>,
    shutdown: &Arc<AtomicBool>,
    scrub_timeout: Duration,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(4096, cloned);
    let request_line = match read_bounded_line(&mut reader, STUDIO_MAX_REQUEST_LINE_BYTES) {
        BoundedLineResult::Line(line) => line,
        BoundedLineResult::TooLong => {
            let _ = write_http_response(
                &mut stream,
                "414 URI Too Long",
                "text/plain; charset=utf-8",
                b"request line exceeds 4 KiB limit",
            );
            drain_unread_nonblocking(&mut stream);
            return;
        }
        BoundedLineResult::Eof | BoundedLineResult::IoErr => return,
    };
    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        let _ = write_http_response(&mut stream, "400 Bad Request", "text/plain", b"bad request");
        drain_unread_nonblocking(&mut stream);
        return;
    }
    let method = parts[0];
    let target = parts[1];
    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
    let header_deadline = Instant::now() + Duration::from_secs(5);
    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut total_header_bytes = 0usize;
    let mut header_count = 0usize;
    let mut host_count = 0usize;
    loop {
        #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
        let now_inst = Instant::now();
        if now_inst >= header_deadline {
            let _ = write_http_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain; charset=utf-8",
                b"header read timeout",
            );
            drain_unread_nonblocking(&mut stream);
            return;
        }
        let _ = stream.set_read_timeout(Some(header_deadline.saturating_duration_since(now_inst)));
        let remaining = STUDIO_MAX_TOTAL_HEADER_BYTES.saturating_sub(total_header_bytes);
        let line = match read_bounded_line(&mut reader, remaining.max(2)) {
            BoundedLineResult::Line(l) => l,
            BoundedLineResult::TooLong => {
                let _ = write_http_response(
                    &mut stream,
                    "431 Request Header Fields Too Large",
                    "text/plain; charset=utf-8",
                    b"headers exceed 16 KiB limit",
                );
                drain_unread_nonblocking(&mut stream);
                return;
            }
            BoundedLineResult::Eof | BoundedLineResult::IoErr => return,
        };
        if line.trim().is_empty() {
            break;
        }
        total_header_bytes = total_header_bytes.saturating_add(line.len());
        header_count = header_count.saturating_add(1);
        if header_count > STUDIO_MAX_HEADER_COUNT
            || total_header_bytes > STUDIO_MAX_TOTAL_HEADER_BYTES
        {
            let _ = write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                b"too many or too large HTTP headers",
            );
            drain_unread_nonblocking(&mut stream);
            return;
        }
        let Some((k, v)) = line.split_once(':') else {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"malformed header",
            );
            drain_unread_nonblocking(&mut stream);
            return;
        };
        let key = k.trim().to_ascii_lowercase();
        if key == "host" {
            host_count = host_count.saturating_add(1);
        }
        headers.insert(key, v.trim().to_string());
    }
    if host_count != 1 {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"missing or duplicate Host header",
        );
        drain_unread_nonblocking(&mut stream);
        return;
    }
    if let Some(host) = headers.get("host")
        && !is_loopback_host(host)
    {
        let _ = write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"invalid Host header",
        );
        drain_unread_nonblocking(&mut stream);
        return;
    }
    if let Some(origin) = headers.get("origin")
        && !is_loopback_origin(origin)
    {
        let _ = write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain",
            b"cross-origin request rejected",
        );
        drain_unread_nonblocking(&mut stream);
        return;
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
        if method != "GET" {
            let _ = write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain",
                b"GET required for WebSocket upgrade",
            );
            return;
        }
        let upgrade_ok = headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
        let conn_ok = headers.get("connection").is_some_and(|v| {
            v.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
        });
        let ver_ok = headers
            .get("sec-websocket-version")
            .is_some_and(|v| v.trim() == "13");
        if !upgrade_ok || !conn_ok || !ver_ok {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"invalid RFC 6455 WebSocket upgrade headers",
            );
            return;
        }
        if let Some(ws_key) = headers.get("sec-websocket-key")
            && is_valid_ws_client_key(ws_key)
        {
            let accept = ws_accept_key(ws_key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(upgrade.as_bytes()).is_err() {
                return;
            }
            let _ = stream.flush();
            let mut heartbeat_seq: u64 = 0;
            let mut last_sent_step: Option<u64> = None;
            let mut last_sent_seq_id: Option<u64> = None;
            let mut ws_pending: Vec<u8> = Vec::new();
            let mut idle_ticks = 0u32;
            'ws_loop: while !shutdown.load(Ordering::Acquire) {
                let frame = latest_frame
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if last_sent_step != Some(frame.step) {
                    heartbeat_seq = heartbeat_seq.saturating_add(1);
                    let delta = StudioWsDelta::from_frame(
                        &frame,
                        last_sent_step,
                        last_sent_seq_id,
                        heartbeat_seq,
                    );
                    last_sent_step = Some(frame.step);
                    if let Some(last_ev) = frame.recent_events.last() {
                        last_sent_seq_id = Some(last_ev.seq_id);
                    } else if delta.frame_type == "full" {
                        last_sent_seq_id = None;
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
                    // Emit periodic 1 Hz lightweight watchdog heartbeat frames while idle.
                    if idle_ticks >= 15 {
                        idle_ticks = 0;
                        heartbeat_seq = heartbeat_seq.saturating_add(1);
                        let ping = StudioWsHeartbeat {
                            frame_type: "heartbeat".to_string(),
                            heartbeat_seq,
                            step: frame.step,
                            sim_time_ns: frame.sim_time_ns,
                        };
                        if let Ok(json) = serde_json::to_vec(&ping) {
                            let ws_bytes = encode_ws_text_frame(&json);
                            if stream.write_all(&ws_bytes).is_err() || stream.flush().is_err() {
                                break;
                            }
                        }
                    }
                }
                // Poll client RFC 6455 frames until the next 15 Hz push tick.
                #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
                let next_tick = Instant::now() + Duration::from_millis(STUDIO_FRAME_INTERVAL_MS);
                loop {
                    #[allow(clippy::disallowed_types, clippy::disallowed_methods)]
                    let now_inst = Instant::now();
                    if now_inst >= next_tick || shutdown.load(Ordering::Acquire) {
                        break;
                    }
                    let wait = next_tick
                        .saturating_duration_since(now_inst)
                        .max(Duration::from_millis(1));
                    let _ = reader.get_ref().set_read_timeout(Some(wait));
                    match read_ws_client_frame_buffered(&mut reader, &mut ws_pending) {
                        WsClientFrame::Ping(payload) => {
                            let pong = encode_ws_frame(0x8A, &payload);
                            if stream.write_all(&pong).is_err() || stream.flush().is_err() {
                                break 'ws_loop;
                            }
                        }
                        WsClientFrame::Close(payload) => {
                            let code = if payload.len() >= 2 {
                                &payload[..2]
                            } else {
                                &[]
                            };
                            let close = encode_ws_frame(0x88, code);
                            let _ = stream.write_all(&close);
                            let _ = stream.flush();
                            break 'ws_loop;
                        }
                        WsClientFrame::ProtocolError => {
                            let close = encode_ws_frame(0x88, &1002u16.to_be_bytes());
                            let _ = stream.write_all(&close);
                            let _ = stream.flush();
                            break 'ws_loop;
                        }
                        WsClientFrame::Closed => break 'ws_loop,
                        WsClientFrame::Timeout => break,
                        WsClientFrame::Other => {}
                    }
                }
            }
        } else {
            let _ = write_http_response(
                &mut stream,
                "400 Bad Request",
                "text/plain",
                b"invalid or missing Sec-WebSocket-Key",
            );
        }
        return;
    }

    match (method, path) {
        ("GET", "/" | "/index.html") => {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                STUDIO_UI_HTML.as_bytes(),
            );
        }
        ("GET", "/api/state") => {
            let frame = latest_frame
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Ok(json) = serde_json::to_vec(&frame) {
                let _ = write_http_response(&mut stream, "200 OK", "application/json", &json);
            }
        }
        ("POST", "/api/scrub") => {
            let step = parse_query_param(target, "step")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let (reply_tx, reply_rx) = mpsc::channel();
            match worker_tx.send(WorkerCommand::Scrub {
                step,
                reply: reply_tx,
            }) {
                Err(_) => {
                    let _ = write_http_response(
                        &mut stream,
                        "503 Service Unavailable",
                        "application/json",
                        br#"{"error":"studio worker unavailable"}"#,
                    );
                }
                Ok(()) => match reply_rx.recv_timeout(scrub_timeout) {
                    Ok(Ok(frame)) => {
                        if let Ok(json) = serde_json::to_vec(&frame) {
                            let _ = write_http_response(
                                &mut stream,
                                "200 OK",
                                "application/json",
                                &json,
                            );
                        }
                    }
                    Ok(Err(msg)) => {
                        let body = serde_json::json!({ "error": msg }).to_string();
                        let _ = write_http_response(
                            &mut stream,
                            "500 Internal Server Error",
                            "application/json",
                            body.as_bytes(),
                        );
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {
                        let _ = write_http_response(
                            &mut stream,
                            "504 Gateway Timeout",
                            "application/json",
                            br#"{"error":"scrub timed out"}"#,
                        );
                    }
                    Err(mpsc::RecvTimeoutError::Disconnected) => {
                        let _ = write_http_response(
                            &mut stream,
                            "503 Service Unavailable",
                            "application/json",
                            br#"{"error":"studio worker disconnected"}"#,
                        );
                    }
                },
            }
        }
        (_, "/" | "/index.html" | "/api/state" | "/api/scrub") => {
            let _ = write_http_response(
                &mut stream,
                "405 Method Not Allowed",
                "text/plain",
                b"method not allowed",
            );
        }
        _ => {
            let _ = write_http_response(&mut stream, "404 Not Found", "text/plain", b"not found");
        }
    }
}

/// Serializes scrub execution and `latest_frame` publication on the single worker thread
/// so concurrent `/api/scrub` handlers can never overwrite newer frames with older ones.
fn run_studio_worker(
    mut engine: StudioTimelineEngine,
    worker_rx: mpsc::Receiver<WorkerCommand>,
    latest_frame: Arc<Mutex<StudioFrame>>,
) {
    while let Ok(cmd) = worker_rx.recv() {
        match cmd {
            WorkerCommand::Scrub { step, reply } => {
                let res = engine.scrub(step).map_err(|e| e.to_string());
                if let Ok(ref frame) = res {
                    *latest_frame.lock().unwrap_or_else(|e| e.into_inner()) = frame.clone();
                }
                let _ = reply.send(res);
            }
            WorkerCommand::Shutdown => break,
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
    /// Event scheduling strategy (`fifo`, `pctcp`, `urw`, `pos`, `dpor`, or `ql`).
    pub scheduler: String,
    /// PCTCP bug depth when `scheduler == "pctcp"`.
    pub pctcp_depth: usize,
}

/// Starts the localhost `detwasm studio` server and blocks until terminated.
pub fn run_studio(cfg: StudioConfig) -> Result<ExitCode, DetError> {
    let safe_wasm = validate_workspace_path(&cfg.workspace_root, &cfg.wasm)?;
    let wasm_bytes = std::fs::read(&safe_wasm)?;
    let chaos = ChaosConfig {
        scheduler: crate::parse_scheduler_mode(&cfg.scheduler, cfg.pctcp_depth)?,
        ..ChaosConfig::default()
    };
    let mut engine = StudioTimelineEngine::new_with_chaos(
        &wasm_bytes,
        Seed64(cfg.seed),
        cfg.nodes,
        cfg.bug_mode,
        cfg.steps,
        cfg.max_memory_bytes,
        chaos,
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
    let worker_latest = Arc::clone(&latest_frame);
    let worker_handle = std::thread::spawn(move || {
        run_studio_worker(engine, worker_rx, worker_latest);
    });

    println!("detwasm studio listening on http://{bound_addr}/?token={token}");
    println!("  workspace_root: {}", cfg.workspace_root.display());
    println!("  target: {}", safe_wasm.display());

    let active_clients = Arc::new(AtomicUsize::new(0));
    for mut conn in listener.incoming().flatten() {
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

    shutdown.store(true, Ordering::Release);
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
            for _ in 0..4 {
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

        let method_err = send_req(&format!(
            "GET /api/scrub?step=50&token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
        assert!(method_err.starts_with("HTTP/1.1 405 Method Not Allowed"));

        let ok = send_req(&format!(
            "POST /api/scrub?step=50&token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
        assert!(ok.starts_with("HTTP/1.1 200 OK"));
        assert!(ok.contains("\"step\":50"));

        srv.join().unwrap();
        shutdown.store(true, Ordering::Release);
        let _ = tx.send(WorkerCommand::Shutdown);
        worker.join().unwrap();
    }

    #[test]
    fn ws_delta_preserves_seq_id_zero_when_prev_seq_is_none() {
        let frame = StudioFrame {
            step: 1,
            max_steps: 10,
            num_nodes: 3,
            sim_time_ns: 1_000,
            merkle_root: "00".repeat(32),
            fault_count: 0,
            violation_count: 0,
            violation_message: None,
            checkpoints_cached: 1,
            scrub_latency_us: 10,
            recent_events: vec![
                TriageTraceRow {
                    seq_id: 0,
                    sim_time_ns: 0,
                    node_id: 0,
                    kind: "Tick".to_string(),
                },
                TriageTraceRow {
                    seq_id: 1,
                    sim_time_ns: 1_000,
                    node_id: 1,
                    kind: "DeliverMsg".to_string(),
                },
            ],
            memory_diffs: Vec::new(),
        };
        let delta = StudioWsDelta::from_frame(&frame, Some(0), None, 1);
        assert_eq!(delta.frame_type, "delta");
        assert_eq!(delta.delta_events.len(), 2);
        assert_eq!(delta.delta_events[0].seq_id, 0);
    }

    #[test]
    fn http_server_rejects_oversized_request_line_and_headers_and_caps_concurrency() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = generate_session_token();
        let token2 = generate_session_token();
        assert_ne!(token, token2, "OS CSPRNG session tokens must be distinct");

        let dummy_frame = StudioFrame {
            step: 0,
            max_steps: 10,
            num_nodes: 1,
            sim_time_ns: 0,
            merkle_root: String::new(),
            fault_count: 0,
            violation_count: 0,
            violation_message: None,
            checkpoints_cached: 1,
            scrub_latency_us: 1,
            recent_events: Vec::new(),
            memory_diffs: Vec::new(),
        };
        let latest = Arc::new(Mutex::new(dummy_frame));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel::<WorkerCommand>();

        let tok_srv = token.clone();
        let latest_srv = Arc::clone(&latest);
        let sd_srv = Arc::clone(&shutdown);
        let tx_srv = tx.clone();
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((conn, _)) = listener.accept() {
                    handle_client(conn, &tok_srv, &tx_srv, &latest_srv, &sd_srv);
                }
            }
        });

        let send_req = |req: String| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        };

        // 1. Oversized request line (> 4 KiB) -> 414 URI Too Long
        let huge_path = "a".repeat(STUDIO_MAX_REQUEST_LINE_BYTES + 256);
        let resp_414 = send_req(format!(
            "GET /{huge_path}?token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n"
        ));
        assert!(
            resp_414.starts_with("HTTP/1.1 414"),
            "expected 414, got: {resp_414}"
        );

        // 2. Oversized header block (> 16 KiB) -> 431 Request Header Fields Too Large
        let mut huge_headers =
            format!("GET /api/state?token={token} HTTP/1.1\r\nHost: localhost\r\n");
        for i in 0..70 {
            huge_headers.push_str(&format!("X-Flood-{i}: {}\r\n", "v".repeat(300)));
        }
        huge_headers.push_str("\r\n");
        let resp_431 = send_req(huge_headers);
        assert!(
            resp_431.starts_with("HTTP/1.1 431"),
            "expected 431, got: {resp_431}"
        );
        srv.join().unwrap();

        // 3. Concurrency slot guard strictly enforces cap and releases on Drop.
        let active = Arc::new(AtomicUsize::new(0));
        let g1 = try_acquire_client_slot(&active, 2).expect("slot 1");
        let g2 = try_acquire_client_slot(&active, 2).expect("slot 2");
        assert!(
            try_acquire_client_slot(&active, 2).is_none(),
            "3rd slot must fail when cap is 2"
        );
        drop(g1);
        let _g3 = try_acquire_client_slot(&active, 2).expect("slot freed after drop");
        drop(g2);
    }

    #[test]
    fn studio_lru_touch_on_hit_moves_checkpoint_to_mru_tail() {
        let root = workspace_root();
        let wasm_bytes = std::fs::read(root.join("guests/kv_raft.wasm")).expect("read kv_raft");
        let mut engine =
            StudioTimelineEngine::new(&wasm_bytes, Seed64(5), 3, 1, 100, 16 * 1024 * 1024)
                .expect("init studio engine");
        let _ = engine.scrub(80).expect("scrub 80");
        assert!(engine.lru_order.len() >= 3);
        let stride = engine.checkpoint_stride;
        // Scrubbing back to `stride` touches it as MRU (tail of lru_order).
        let _ = engine.scrub(stride).expect("scrub to first stride ckpt");
        assert_eq!(engine.lru_order.back().copied(), Some(stride));
    }

    fn build_masked_client_ws_frame(opcode: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut out = vec![0x80 | (opcode & 0x0F), 0x80 | (payload.len() as u8)];
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        out
    }

    fn read_server_ws_frame(stream: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        stream.read_exact(&mut hdr).expect("read ws header");
        let opcode = hdr[0] & 0x0F;
        let len7 = (hdr[1] & 0x7F) as usize;
        let len = match len7 {
            0..=125 => len7,
            126 => {
                let mut ext = [0u8; 2];
                stream.read_exact(&mut ext).expect("read len16");
                u16::from_be_bytes(ext) as usize
            }
            _ => panic!("unexpected large ws frame in test"),
        };
        let mut payload = vec![0u8; len];
        if len > 0 {
            stream.read_exact(&mut payload).expect("read ws payload");
        }
        (opcode, payload)
    }

    fn dummy_studio_frame() -> StudioFrame {
        StudioFrame {
            step: 0,
            max_steps: 10,
            num_nodes: 1,
            sim_time_ns: 0,
            merkle_root: String::new(),
            fault_count: 0,
            violation_count: 0,
            violation_message: None,
            checkpoints_cached: 1,
            scrub_latency_us: 1,
            recent_events: Vec::new(),
            memory_diffs: Vec::new(),
        }
    }

    #[test]
    fn loopback_host_handles_ipv6_brackets_and_rejects_missing_or_duplicate_host() {
        assert!(is_loopback_host("localhost"));
        assert!(is_loopback_host("localhost:7878"));
        assert!(is_loopback_host("127.0.0.1:7878"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("[::1]:7878"));
        assert!(is_loopback_origin("http://[::1]:7878"));
        assert!(!is_loopback_host("[::1]:99999"));
        assert!(!is_loopback_host("[::2]:7878"));
        assert!(!is_loopback_host("evil.example:7878"));

        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = generate_session_token();
        let latest = Arc::new(Mutex::new(dummy_studio_frame()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, _rx) = mpsc::channel::<WorkerCommand>();

        let tok_srv = token.clone();
        let latest_srv = Arc::clone(&latest);
        let sd_srv = Arc::clone(&shutdown);
        let tx_srv = tx.clone();
        let srv = std::thread::spawn(move || {
            for _ in 0..4 {
                if let Ok((conn, _)) = listener.accept() {
                    handle_client(conn, &tok_srv, &tx_srv, &latest_srv, &sd_srv);
                }
            }
        });

        let send_req = |req: String| -> String {
            let mut s = TcpStream::connect(addr).unwrap();
            let _ = s.write_all(req.as_bytes());
            let mut resp = String::new();
            let _ = s.read_to_string(&mut resp);
            resp
        };

        // Missing Host -> 400
        let r_missing = send_req(format!("GET /api/state?token={token} HTTP/1.1\r\n\r\n"));
        assert!(r_missing.starts_with("HTTP/1.1 400"), "got: {r_missing}");

        // Duplicate Host -> 400
        let r_dup = send_req(format!(
            "GET /api/state?token={token} HTTP/1.1\r\nHost: localhost\r\nHost: 127.0.0.1\r\n\r\n"
        ));
        assert!(r_dup.starts_with("HTTP/1.1 400"), "got: {r_dup}");

        // Non-loopback Host -> 403
        let r_evil = send_req(format!(
            "GET /api/state?token={token} HTTP/1.1\r\nHost: evil.com\r\n\r\n"
        ));
        assert!(r_evil.starts_with("HTTP/1.1 403"), "got: {r_evil}");

        // IPv6 loopback Host with port -> 200
        let r_ipv6 = send_req(format!(
            "GET /api/state?token={token} HTTP/1.1\r\nHost: [::1]:7878\r\n\r\n"
        ));
        assert!(r_ipv6.starts_with("HTTP/1.1 200 OK"), "got: {r_ipv6}");

        srv.join().unwrap();
    }

    #[test]
    fn websocket_responds_to_ping_and_closes_cleanly_releasing_client_slot() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = generate_session_token();
        let latest = Arc::new(Mutex::new(dummy_studio_frame()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let active = Arc::new(AtomicUsize::new(0));
        let (tx, _rx) = mpsc::channel::<WorkerCommand>();

        let tok_srv = token.clone();
        let latest_srv = Arc::clone(&latest);
        let sd_srv = Arc::clone(&shutdown);
        let active_srv = Arc::clone(&active);
        let tx_srv = tx.clone();
        let srv = std::thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let _guard = try_acquire_client_slot(&active_srv, 4).expect("slot");
            handle_client(conn, &tok_srv, &tx_srv, &latest_srv, &sd_srv);
        });

        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let upgrade_req = format!(
            "GET /ws?token={token} HTTP/1.1\r\n             Host: [::1]:7878\r\n             Upgrade: websocket\r\n             Connection: Upgrade\r\n             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        s.write_all(upgrade_req.as_bytes()).unwrap();

        // Read HTTP 101 response header up to \r\n\r\n.
        let mut resp_hdr = Vec::new();
        let mut b = [0u8; 1];
        while !resp_hdr.ends_with(b"\r\n\r\n") {
            s.read_exact(&mut b).unwrap();
            resp_hdr.push(b[0]);
        }
        let hdr_str = String::from_utf8_lossy(&resp_hdr);
        assert!(hdr_str.starts_with("HTTP/1.1 101 Switching Protocols"));

        // Drain initial full delta text frame.
        let (op0, _) = read_server_ws_frame(&mut s);
        assert_eq!(op0, 0x1, "expected initial text frame");

        // Send masked Ping and expect unmasked Pong echoing payload.
        let ping = build_masked_client_ws_frame(0x9, b"ping-42", [0x12, 0x34, 0x56, 0x78]);
        s.write_all(&ping).unwrap();
        let mut got_pong = false;
        for _ in 0..4 {
            let (op, payload) = read_server_ws_frame(&mut s);
            if op == 0xA {
                assert_eq!(payload, b"ping-42");
                got_pong = true;
                break;
            }
        }
        assert!(got_pong, "server must reply to Ping with Pong");

        // Send masked Close(1000) and expect Close reply + slot release.
        let close =
            build_masked_client_ws_frame(0x8, &1000u16.to_be_bytes(), [0xAA, 0xBB, 0xCC, 0xDD]);
        s.write_all(&close).unwrap();
        let mut got_close = false;
        for _ in 0..4 {
            let (op, payload) = read_server_ws_frame(&mut s);
            if op == 0x8 {
                assert_eq!(payload, 1000u16.to_be_bytes());
                got_close = true;
                break;
            }
        }
        assert!(got_close, "server must reply to Close with Close");

        srv.join().unwrap();
        assert_eq!(
            active.load(Ordering::Acquire),
            0,
            "client slot must be released"
        );
    }

    #[test]
    fn scrub_endpoint_returns_504_json_on_timeout() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let token = generate_session_token();
        let latest = Arc::new(Mutex::new(dummy_studio_frame()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let (tx, _rx_stalled) = mpsc::channel::<WorkerCommand>();

        let tok_srv = token.clone();
        let latest_srv = Arc::clone(&latest);
        let sd_srv = Arc::clone(&shutdown);
        let tx_srv = tx.clone();
        let srv = std::thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            handle_client_with_timeout(
                conn,
                &tok_srv,
                &tx_srv,
                &latest_srv,
                &sd_srv,
                Duration::from_millis(50),
            );
        });

        let mut s = TcpStream::connect(addr).unwrap();
        let req =
            format!("POST /api/scrub?step=5&token={token} HTTP/1.1\r\nHost: localhost\r\n\r\n");
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        let _ = s.read_to_string(&mut resp);
        assert!(
            resp.starts_with("HTTP/1.1 504 Gateway Timeout"),
            "got: {resp}"
        );
        assert!(resp.contains("application/json"));
        assert!(resp.contains("scrub timed out"));
        srv.join().unwrap();
    }

    #[test]
    fn studio_cached_checkpoints_survive_store_budget_pressure() {
        let root = workspace_root();
        let wasm_bytes = std::fs::read(root.join("guests/kv_raft.wasm")).expect("read kv_raft");
        let mut engine =
            StudioTimelineEngine::new(&wasm_bytes, Seed64(5), 3, 0, 100, 16 * 1024 * 1024)
                .expect("init studio engine");
        let f0 = engine.scrub(0).expect("scrub 0");
        assert!(!f0.merkle_root.is_empty());

        // Force aggressive SnapshotStore budget GC; retained Studio checkpoints must survive.
        engine.cluster.snapshots.set_memory_budget_bytes(Some(1));
        let _ = engine.scrub(80).expect("scrub 80 under budget pressure");
        assert!(engine.checkpoints.len() >= 3);
        for (&step, &sid) in &engine.checkpoints {
            assert!(
                engine.cluster.snapshots.get(sid).is_some(),
                "cached checkpoint at step {step} was evicted behind Studio's back"
            );
        }
        let f0_again = engine.scrub(0).expect("scrub back to 0");
        assert_eq!(f0_again.merkle_root, f0.merkle_root);

        // Lowering Studio's own LRU cap must release both refs so live snapshots stay bounded.
        engine.max_checkpoints = 4;
        let _ = engine.scrub(100).expect("scrub 100 with small cache cap");
        assert!(engine.live_snapshot_count() <= engine.checkpoints.len());
    }

    #[test]
    fn studio_startup_computes_stride_in_o1_for_huge_steps() {
        let root = workspace_root();
        let wasm_bytes = std::fs::read(root.join("guests/kv_raft.wasm")).expect("read kv_raft");
        let engine = StudioTimelineEngine::new(
            &wasm_bytes,
            Seed64(1),
            1,
            0,
            10_000_000_000,
            16 * 1024 * 1024,
        )
        .expect("init studio with huge max_steps");
        assert!((4..=32).contains(&engine.checkpoint_stride));
    }

    #[test]
    fn rfc6455_rejects_rsv_bits_non_minimal_lengths_invalid_close_codes_and_bad_keys() {
        assert!(is_valid_ws_client_key("dGhlIHNhbXBsZSBub25jZQ=="));
        assert!(!is_valid_ws_client_key("short"));
        assert!(!is_valid_ws_client_key("dGhlIHNhbXBsZSBub25jZR==")); // non-zero trailing bits

        // RSV1 set -> ProtocolError
        let rsv = [0xC1u8, 0x80, 0, 0, 0, 0];
        assert!(matches!(
            read_ws_client_frame(&mut std::io::Cursor::new(&rsv)),
            WsClientFrame::ProtocolError
        ));
        // Non-minimal 16-bit length (100 < 126) -> ProtocolError
        let non_min = [0x81u8, 0x80 | 126, 0, 100, 0, 0, 0, 0];
        assert!(matches!(
            read_ws_client_frame(&mut std::io::Cursor::new(&non_min)),
            WsClientFrame::ProtocolError
        ));
        // Invalid close code 1006 -> ProtocolError
        let bad_close = [0x88u8, 0x82, 0, 0, 0, 0, 0x03, 0xEE];
        assert!(matches!(
            read_ws_client_frame(&mut std::io::Cursor::new(&bad_close)),
            WsClientFrame::ProtocolError
        ));
    }

    #[test]
    fn ws_frame_reader_resumes_partial_frame_across_timeout() {
        struct SplitTimeoutReader {
            part1: Vec<u8>,
            part2: Vec<u8>,
            stage: usize,
        }
        impl std::io::Read for SplitTimeoutReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                match self.stage {
                    0 => {
                        self.stage = 1;
                        let n = self.part1.len().min(buf.len());
                        buf[..n].copy_from_slice(&self.part1[..n]);
                        Ok(n)
                    }
                    1 => {
                        self.stage = 2;
                        Err(std::io::Error::new(
                            std::io::ErrorKind::WouldBlock,
                            "timeout",
                        ))
                    }
                    2 => {
                        self.stage = 3;
                        let n = self.part2.len().min(buf.len());
                        buf[..n].copy_from_slice(&self.part2[..n]);
                        Ok(n)
                    }
                    _ => Ok(0),
                }
            }
        }
        // Masked Ping frame with 2-byte payload "hi" split mid-header across a WouldBlock timeout.
        let mask = [0x11, 0x22, 0x33, 0x44];
        let frame = [
            0x89,
            0x82,
            mask[0],
            mask[1],
            mask[2],
            mask[3],
            b'h' ^ mask[0],
            b'i' ^ mask[1],
        ];
        let mut r = SplitTimeoutReader {
            part1: frame[..3].to_vec(),
            part2: frame[3..].to_vec(),
            stage: 0,
        };
        let mut pending = Vec::new();
        assert!(matches!(
            read_ws_client_frame_buffered(&mut r, &mut pending),
            WsClientFrame::Timeout
        ));
        assert_eq!(pending.len(), 3);
        assert!(matches!(
            read_ws_client_frame_buffered(&mut r, &mut pending),
            WsClientFrame::Ping(p) if p == b"hi"
        ));
        assert!(pending.is_empty());
    }
}
