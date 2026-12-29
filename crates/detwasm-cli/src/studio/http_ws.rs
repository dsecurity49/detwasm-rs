use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use detwasm_types::DetError;

use super::engine::WorkerCommand;
use super::fill_os_random;
use super::{
    STUDIO_FRAME_INTERVAL_MS, STUDIO_MAX_BODY_BYTES, STUDIO_MAX_HEADER_COUNT,
    STUDIO_MAX_REQUEST_LINE_BYTES, STUDIO_MAX_TOTAL_HEADER_BYTES, STUDIO_UI_HTML, StudioApiError,
    StudioFrame, StudioInjectedFault, StudioWsDelta, StudioWsHeartbeat,
};

/// Generates a 128-bit lowercase hex session token from OS CSPRNG entropy.
pub fn generate_session_token() -> String {
    let mut raw = [0u8; 16];
    assert!(
        fill_os_random(&mut raw),
        "OS CSPRNG unavailable; cannot generate secure detwasm studio session token"
    );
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
pub(super) fn sha1_digest(input: &[u8]) -> [u8; 20] {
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

pub(super) fn base64_encode(bytes: &[u8]) -> String {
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
pub(super) fn is_valid_ws_client_key(key: &str) -> bool {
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

pub(super) fn encode_ws_frame(first_byte: u8, payload: &[u8]) -> Vec<u8> {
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

pub(super) fn encode_ws_text_frame(payload: &[u8]) -> Vec<u8> {
    encode_ws_frame(0x81, payload)
}

pub(super) enum WsClientFrame {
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

pub(super) fn read_ws_client_frame_buffered<R: std::io::Read>(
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
pub(super) fn read_ws_client_frame<R: std::io::Read>(reader: &mut R) -> WsClientFrame {
    let mut pending = Vec::new();
    read_ws_client_frame_buffered(reader, &mut pending)
}

pub(super) fn parse_query_param(target: &str, key: &str) -> Option<String> {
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

pub(super) fn is_loopback_host(host: &str) -> bool {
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

pub(super) fn is_loopback_host_for_port(host: &str, expected_port: u16) -> bool {
    if !is_loopback_host(host) {
        return false;
    }
    if expected_port == 0 {
        return true;
    }
    let h = host.trim().to_ascii_lowercase();
    let port = if let Some(rest) = h.strip_prefix('[') {
        let Some((_, after)) = rest.split_once(']') else {
            return false;
        };
        if after.is_empty() {
            80u16
        } else if let Some(p) = after.strip_prefix(':').and_then(|s| s.parse::<u16>().ok()) {
            p
        } else {
            return false;
        }
    } else if let Some((_, port_str)) = h.split_once(':') {
        let Ok(p) = port_str.parse::<u16>() else {
            return false;
        };
        p
    } else {
        80u16
    };
    port == expected_port
}

pub(super) fn is_loopback_origin(origin: &str, expected_port: u16) -> bool {
    let o = origin.trim().to_ascii_lowercase();
    let Some(rest) = o.strip_prefix("http://") else {
        return false;
    };
    let default_port = 80u16;
    if rest.is_empty() || rest.contains('/') {
        return false;
    }
    let (host, port) = if let Some(after_open) = rest.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6 != "::1" {
            return false;
        }
        if tail.is_empty() {
            ("::1", default_port)
        } else if let Some(port_str) = tail.strip_prefix(':') {
            let Ok(p) = port_str.parse::<u16>() else {
                return false;
            };
            ("::1", p)
        } else {
            return false;
        }
    } else if let Some((h, port_str)) = rest.rsplit_once(':') {
        let Ok(p) = port_str.parse::<u16>() else {
            return false;
        };
        (h, p)
    } else {
        (rest, default_port)
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1") && port == expected_port
}

pub(super) fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    use std::fmt::Write as _;
    let mut header = String::with_capacity(160);
    let _ = write!(
        header,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' ws: wss:\r\nConnection: close\r\n\r\n",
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

pub(super) struct ClientSlotGuard {
    active: Arc<AtomicUsize>,
}

impl Drop for ClientSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn try_acquire_client_slot(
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

#[derive(serde::Deserialize)]
struct BranchInjectRequest {
    #[serde(default)]
    from_branch: u32,
    at_step: u64,
    fault: StudioInjectedFault,
    #[serde(default = "default_advance_steps")]
    advance_steps: u64,
    #[serde(default)]
    label: Option<String>,
}

fn default_advance_steps() -> u64 {
    20
}

#[derive(serde::Deserialize)]
struct BranchSelectRequest {
    branch_id: u32,
    #[serde(default)]
    step: Option<u64>,
}

#[derive(serde::Deserialize)]
struct BranchDeleteRequest {
    branch_id: u32,
}

fn read_bounded_json_body<R: Read>(
    reader: &mut R,
    headers: &BTreeMap<String, String>,
    content_length_count: usize,
) -> Result<Vec<u8>, (&'static str, &'static str)> {
    if headers.contains_key("transfer-encoding") {
        return Err((
            "501 Not Implemented",
            r#"{"error":"Transfer-Encoding is not supported; send Content-Length"}"#,
        ));
    }
    let ct = headers
        .get("content-type")
        .map(String::as_str)
        .unwrap_or("");
    let ct_media = ct.split(';').next().unwrap_or("").trim();
    if !ct_media.eq_ignore_ascii_case("application/json") {
        return Err((
            "415 Unsupported Media Type",
            r#"{"error":"Content-Type: application/json required"}"#,
        ));
    }
    if content_length_count != 1 {
        return Err((
            "400 Bad Request",
            r#"{"error":"missing or duplicate Content-Length header"}"#,
        ));
    }
    let Some(cl_raw) = headers.get("content-length") else {
        return Err(("400 Bad Request", r#"{"error":"missing Content-Length"}"#));
    };
    let Ok(cl) = cl_raw.trim().parse::<usize>() else {
        return Err(("400 Bad Request", r#"{"error":"invalid Content-Length"}"#));
    };
    if cl > STUDIO_MAX_BODY_BYTES {
        return Err((
            "413 Payload Too Large",
            r#"{"error":"request body exceeds 16 KiB limit"}"#,
        ));
    }
    let mut buf = vec![0u8; cl];
    if cl > 0 && reader.read_exact(&mut buf).is_err() {
        return Err(("400 Bad Request", r#"{"error":"truncated request body"}"#));
    }
    Ok(buf)
}

fn write_worker_json_result<T: serde::Serialize>(
    stream: &mut TcpStream,
    res: Result<Result<T, StudioApiError>, mpsc::RecvTimeoutError>,
) {
    match res {
        Ok(Ok(val)) => {
            if let Ok(json) = serde_json::to_vec(&val) {
                let _ = write_http_response(stream, "200 OK", "application/json", &json);
            }
        }
        Ok(Err(err)) => {
            let body = serde_json::json!({ "error": err.message }).to_string();
            let _ = write_http_response(stream, err.status, "application/json", body.as_bytes());
        }
        Err(mpsc::RecvTimeoutError::Timeout) => {
            let _ = write_http_response(
                stream,
                "504 Gateway Timeout",
                "application/json",
                br#"{"error":"studio worker timed out"}"#,
            );
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {
            let _ = write_http_response(
                stream,
                "503 Service Unavailable",
                "application/json",
                br#"{"error":"studio worker disconnected"}"#,
            );
        }
    }
}

pub(super) fn handle_client(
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

pub(super) fn handle_client_with_timeout(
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
    let mut origin_count = 0usize;
    let mut content_length_count = 0usize;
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
        } else if key == "origin" {
            origin_count = origin_count.saturating_add(1);
        } else if key == "content-length" {
            content_length_count = content_length_count.saturating_add(1);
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
    let local_port = stream.local_addr().map(|a| a.port()).unwrap_or(0);
    if let Some(host) = headers.get("host")
        && !is_loopback_host_for_port(host, local_port)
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
    if origin_count > 1 {
        let _ = write_http_response(
            &mut stream,
            "400 Bad Request",
            "text/plain",
            b"duplicate Origin header",
        );
        drain_unread_nonblocking(&mut stream);
        return;
    }
    if let Some(origin) = headers.get("origin")
        && !is_loopback_origin(origin, local_port)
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
            let mut last_sent_sig: Option<(u64, String, usize, usize)> = None;
            let mut last_sent_seq_id: Option<u64> = None;
            let mut ws_pending: Vec<u8> = Vec::new();
            let mut idle_ticks = 0u32;
            'ws_loop: while !shutdown.load(Ordering::Acquire) {
                let frame = latest_frame
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                let cur_sig = (
                    frame.step,
                    frame.merkle_root.clone(),
                    frame.violation_count,
                    frame.fault_count,
                );
                if last_sent_sig.as_ref() != Some(&cur_sig) {
                    heartbeat_seq = heartbeat_seq.saturating_add(1);
                    let delta = StudioWsDelta::from_frame(
                        &frame,
                        last_sent_step,
                        last_sent_seq_id,
                        heartbeat_seq,
                    );
                    last_sent_step = Some(frame.step);
                    last_sent_sig = Some(cur_sig);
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
            let Some(step) = parse_query_param(target, "step").and_then(|s| s.parse::<u64>().ok())
            else {
                let _ = write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"invalid or missing step parameter"}"#,
                );
                return;
            };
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
        ("GET", "/api/diff/memory") => {
            let branch_a = parse_query_param(target, "branch_a")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let branch_b = parse_query_param(target, "branch_b")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(branch_a);
            let node_id = parse_query_param(target, "node")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let (Some(step_a), Some(step_b)) = (
                parse_query_param(target, "step_a").and_then(|v| v.parse::<u64>().ok()),
                parse_query_param(target, "step_b").and_then(|v| v.parse::<u64>().ok()),
            ) else {
                let _ = write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"missing or invalid step_a / step_b parameters"}"#,
                );
                return;
            };
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::DiffMemory {
                    branch_a,
                    step_a,
                    branch_b,
                    step_b,
                    node_id,
                    reply: reply_tx,
                })
                .is_err()
            {
                let _ = write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    br#"{"error":"studio worker unavailable"}"#,
                );
                return;
            }
            write_worker_json_result(&mut stream, reply_rx.recv_timeout(scrub_timeout));
        }
        ("GET", "/api/diff/vfs") => {
            let node_id = parse_query_param(target, "node")
                .and_then(|v| v.parse::<u32>().ok())
                .unwrap_or(0);
            let step_a = parse_query_param(target, "step_a")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0);
            let step_b = parse_query_param(target, "step_b")
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(u64::MAX);
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::DiffVfs {
                    step_a,
                    step_b,
                    node_id,
                    reply: reply_tx,
                })
                .is_err()
            {
                let _ = write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    br#"{"error":"studio worker unavailable"}"#,
                );
                return;
            }
            write_worker_json_result(&mut stream, reply_rx.recv_timeout(scrub_timeout));
        }
        ("GET", "/api/branches") => {
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::ListBranches { reply: reply_tx })
                .is_err()
            {
                let _ = write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    br#"{"error":"studio worker unavailable"}"#,
                );
                return;
            }
            write_worker_json_result(&mut stream, reply_rx.recv_timeout(scrub_timeout));
        }
        ("POST", "/api/branch/inject") => {
            let body = match read_bounded_json_body(&mut reader, &headers, content_length_count) {
                Ok(b) => b,
                Err((status, msg)) => {
                    let _ = write_http_response(
                        &mut stream,
                        status,
                        "application/json",
                        msg.as_bytes(),
                    );
                    drain_unread_nonblocking(&mut stream);
                    return;
                }
            };
            let req: BranchInjectRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    let msg =
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    let _ = write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        msg.as_bytes(),
                    );
                    return;
                }
            };
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::BranchInject {
                    from_branch: req.from_branch,
                    at_step: req.at_step,
                    fault: req.fault,
                    advance_steps: req.advance_steps,
                    label: req.label,
                    reply: reply_tx,
                })
                .is_err()
            {
                let _ = write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    br#"{"error":"studio worker unavailable"}"#,
                );
                return;
            }
            let res = reply_rx.recv_timeout(scrub_timeout).map(|inner| {
                inner.map(|(branch, frame)| serde_json::json!({ "branch": branch, "frame": frame }))
            });
            write_worker_json_result(&mut stream, res);
        }
        ("POST", "/api/branch/select") => {
            let body = match read_bounded_json_body(&mut reader, &headers, content_length_count) {
                Ok(b) => b,
                Err((status, msg)) => {
                    let _ = write_http_response(
                        &mut stream,
                        status,
                        "application/json",
                        msg.as_bytes(),
                    );
                    drain_unread_nonblocking(&mut stream);
                    return;
                }
            };
            let req: BranchSelectRequest = match serde_json::from_slice(&body) {
                Ok(r) => r,
                Err(e) => {
                    let msg =
                        serde_json::json!({ "error": format!("invalid JSON: {e}") }).to_string();
                    let _ = write_http_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        msg.as_bytes(),
                    );
                    return;
                }
            };
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::BranchSelect {
                    branch_id: req.branch_id,
                    step: req.step,
                    reply: reply_tx,
                })
                .is_err()
            {
                let _ = write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    br#"{"error":"studio worker unavailable"}"#,
                );
                return;
            }
            write_worker_json_result(&mut stream, reply_rx.recv_timeout(scrub_timeout));
        }
        ("DELETE", "/api/branch") => {
            let branch_id = if let Some(q) = parse_query_param(target, "id") {
                match q.parse::<u32>() {
                    Ok(id) => id,
                    Err(_) => {
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            br#"{"error":"invalid branch id parameter"}"#,
                        );
                        return;
                    }
                }
            } else {
                let body = match read_bounded_json_body(&mut reader, &headers, content_length_count)
                {
                    Ok(b) => b,
                    Err((status, msg)) => {
                        let _ = write_http_response(
                            &mut stream,
                            status,
                            "application/json",
                            msg.as_bytes(),
                        );
                        drain_unread_nonblocking(&mut stream);
                        return;
                    }
                };
                match serde_json::from_slice::<BranchDeleteRequest>(&body) {
                    Ok(r) => r.branch_id,
                    Err(e) => {
                        let msg = serde_json::json!({ "error": format!("invalid JSON: {e}") })
                            .to_string();
                        let _ = write_http_response(
                            &mut stream,
                            "400 Bad Request",
                            "application/json",
                            msg.as_bytes(),
                        );
                        return;
                    }
                }
            };
            let (reply_tx, reply_rx) = mpsc::channel();
            if worker_tx
                .send(WorkerCommand::BranchDelete {
                    branch_id,
                    reply: reply_tx,
                })
                .is_err()
            {
                let _ = write_http_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "application/json",
                    br#"{"error":"studio worker unavailable"}"#,
                );
                return;
            }
            write_worker_json_result(&mut stream, reply_rx.recv_timeout(scrub_timeout));
        }
        (
            _,
            "/" | "/index.html" | "/api/state" | "/api/scrub" | "/api/diff/memory"
            | "/api/diff/vfs" | "/api/branches" | "/api/branch/inject" | "/api/branch/select"
            | "/api/branch",
        ) => {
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
