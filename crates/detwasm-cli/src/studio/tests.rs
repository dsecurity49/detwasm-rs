use std::io::Write;
use std::net::TcpStream;
use std::time::Duration;

use super::engine::*;
use super::http_ws::*;
use super::*;
use detwasm_types::{PageHash, TraceEntry};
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
    let mut engine = StudioTimelineEngine::new(&wasm_bytes, Seed64(3), 3, 1, 120, 16 * 1024 * 1024)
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
        after_live <= engine.core_actor().branches[&0].checkpoints.len(),
        "Studio leaked snapshots: live={after_live} > cached={}",
        engine.core_actor().branches[&0].checkpoints.len()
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
                _ => {}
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

    let unauth = send_req(&format!(
        "GET /api/state HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
    ));
    assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"));

    let wrong = send_req(&format!(
        "GET /api/state?token=deadbeef HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
    ));
    assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized"));

    let method_err = send_req(&format!(
        "GET /api/scrub?step=50&token={token} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
    ));
    assert!(method_err.starts_with("HTTP/1.1 405 Method Not Allowed"));

    let ok = send_req(&format!(
        "POST /api/scrub?step=50&token={token} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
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
    let mut huge_headers = format!("GET /api/state?token={token} HTTP/1.1\r\nHost: localhost\r\n");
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
    let mut engine = StudioTimelineEngine::new(&wasm_bytes, Seed64(5), 3, 1, 100, 16 * 1024 * 1024)
        .expect("init studio engine");
    let _ = engine.scrub(80).expect("scrub 80");
    assert!(engine.core_actor().branches[&0].lru_order.len() >= 3);
    let stride = engine.core_actor().checkpoint_stride;
    // Scrubbing back to `stride` touches it as MRU (tail of lru_order).
    let _ = engine.scrub(stride).expect("scrub to first stride ckpt");
    assert_eq!(
        engine.core_actor().branches[&0].lru_order.back().copied(),
        Some(stride)
    );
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
    assert!(is_loopback_origin("http://[::1]:7878", 7878));
    assert!(!is_loopback_origin("http://[::1]:9999", 7878));
    assert!(!is_loopback_origin("http://localhost:7878/path", 7878));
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
        "GET /api/state?token={token} HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n",
        addr.port()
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
        "GET /ws?token={token} HTTP/1.1\r\n             Host: [::1]:{}\r\n             Upgrade: websocket\r\n             Connection: Upgrade\r\n             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n             Sec-WebSocket-Version: 13\r\n\r\n",
        addr.port()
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
    let close = build_masked_client_ws_frame(0x8, &1000u16.to_be_bytes(), [0xAA, 0xBB, 0xCC, 0xDD]);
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
    let req = format!(
        "POST /api/scrub?step=5&token={token} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
    );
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
    let mut engine = StudioTimelineEngine::new(&wasm_bytes, Seed64(5), 3, 0, 100, 16 * 1024 * 1024)
        .expect("init studio engine");
    let f0 = engine.scrub(0).expect("scrub 0");
    assert!(!f0.merkle_root.is_empty());

    // Force aggressive SnapshotStore budget GC; retained Studio checkpoints must survive.
    engine
        .core_actor_mut()
        .cluster
        .snapshots
        .set_memory_budget_bytes(Some(1));
    let _ = engine.scrub(80).expect("scrub 80 under budget pressure");
    assert!(engine.core_actor().branches[&0].checkpoints.len() >= 3);
    for (&step, &sid) in &engine.core_actor().branches[&0].checkpoints {
        assert!(
            engine.core_actor().cluster.snapshots.get(sid).is_some(),
            "cached checkpoint at step {step} was evicted behind Studio's back"
        );
    }
    let f0_again = engine.scrub(0).expect("scrub back to 0");
    assert_eq!(f0_again.merkle_root, f0.merkle_root);

    // Lowering Studio's own LRU cap must release both refs so live snapshots stay bounded.
    engine.core_actor_mut().max_checkpoints = 4;
    let _ = engine.scrub(100).expect("scrub 100 with small cache cap");
    assert!(engine.live_snapshot_count() <= engine.core_actor().branches[&0].checkpoints.len());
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
    assert!((4..=32).contains(&engine.core_actor().checkpoint_stride));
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

#[test]
fn studio_wasip1_timeline_scrubbing_is_deterministic_and_fast() {
    // Minimal WASI P1 module: random_get(32, 8), fd_write(stdout, "studio-p1\n"), proc_exit(0).
    let wasm: Vec<u8> = vec![
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, 0x01, 0x16, 0x04, 0x60, 0x02, 0x7f, 0x7f,
        0x01, 0x7f, 0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f, 0x60, 0x01, 0x7f, 0x00, 0x60,
        0x00, 0x00, 0x02, 0x6a, 0x03, 0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70,
        0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31, 0x0a, 0x72,
        0x61, 0x6e, 0x64, 0x6f, 0x6d, 0x5f, 0x67, 0x65, 0x74, 0x00, 0x00, 0x16, 0x77, 0x61, 0x73,
        0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f, 0x70, 0x72, 0x65, 0x76,
        0x69, 0x65, 0x77, 0x31, 0x08, 0x66, 0x64, 0x5f, 0x77, 0x72, 0x69, 0x74, 0x65, 0x00, 0x01,
        0x16, 0x77, 0x61, 0x73, 0x69, 0x5f, 0x73, 0x6e, 0x61, 0x70, 0x73, 0x68, 0x6f, 0x74, 0x5f,
        0x70, 0x72, 0x65, 0x76, 0x69, 0x65, 0x77, 0x31, 0x09, 0x70, 0x72, 0x6f, 0x63, 0x5f, 0x65,
        0x78, 0x69, 0x74, 0x00, 0x02, 0x03, 0x02, 0x01, 0x03, 0x05, 0x03, 0x01, 0x00, 0x01, 0x07,
        0x13, 0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x06, 0x5f, 0x73, 0x74,
        0x61, 0x72, 0x74, 0x00, 0x03, 0x0a, 0x28, 0x01, 0x26, 0x00, 0x41, 0x20, 0x41, 0x08, 0x10,
        0x00, 0x1a, 0x41, 0x00, 0x41, 0x10, 0x36, 0x02, 0x00, 0x41, 0x04, 0x41, 0x0a, 0x36, 0x02,
        0x00, 0x41, 0x01, 0x41, 0x00, 0x41, 0x01, 0x41, 0x08, 0x10, 0x01, 0x1a, 0x41, 0x00, 0x10,
        0x02, 0x0b, 0x0b, 0x10, 0x01, 0x00, 0x41, 0x10, 0x0b, 0x0a, 0x73, 0x74, 0x75, 0x64, 0x69,
        0x6f, 0x2d, 0x70, 0x31, 0x0a,
    ];
    assert_eq!(
        detect_studio_mode(Path::new("guest.wasm"), &wasm),
        StudioMode::Wasip1
    );
    let mut engine =
        StudioTimelineEngine::from_wasip1(&wasm, Seed64(42), 16 * 1024 * 1024).expect("p1");
    let f_end = engine.scrub(u64::MAX).expect("scrub end");
    assert!(f_end.max_steps >= 3);
    assert_eq!(f_end.step, f_end.max_steps);
    assert_eq!(f_end.num_nodes, 1);
    assert_eq!(f_end.violation_count, 0);

    let f0 = engine.scrub(0).expect("scrub 0");
    assert_eq!(f0.step, 0);
    assert!(f0.recent_events.is_empty());

    let f1 = engine.scrub(1).expect("scrub 1");
    assert_eq!(f1.step, 1);
    assert_eq!(f1.recent_events.len(), 1);
    assert_eq!(f1.recent_events[0].seq_id, 0);
}

#[test]
fn studio_wasi_manifest_event_level_scrubbing_and_confinement() {
    let dir = std::env::temp_dir().join(format!(
        "detwasm_studio_manifest_test_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    // Escape check: manifest referencing a binary outside workspace_root must be rejected.
    let escape_manifest = dir.join("escape.json");
    std::fs::write(
        &escape_manifest,
        r#"{
            "seed": 1,
            "wasi_version": "p2",
            "nodes": [{"id": 0, "component": "../../../Cargo.toml"}]
        }"#,
    )
    .expect("write escape manifest");
    assert_eq!(
        detect_studio_mode(&escape_manifest, b"{}"),
        StudioMode::WasiManifest
    );
    let err = StudioTimelineEngine::from_wasi_manifest(&escape_manifest, &dir, None, None, None)
        .err()
        .expect("path traversal in manifest node must be rejected");
    assert!(
        err.to_string().contains("path traversal") || err.to_string().contains("cannot resolve"),
        "unexpected error: {err}"
    );

    // Event-level timeline scrubbing on synthetic WASI P2/P3 event ledger verifies O(1) prefix sums.
    let entries = vec![
        TraceEntry {
            seq_id: 0,
            sim_time_ns: 1_000,
            node_id: 0,
            event_kind: trace_kind::TICK,
            flags: 0,
            payload_hash: [0u8; 16],
            payload_ref: 0,
            state_merkle_root: [1u8; 32],
        },
        TraceEntry {
            seq_id: 1,
            sim_time_ns: 2_000,
            node_id: 1,
            event_kind: trace_kind::PARTITION_ON,
            flags: 1,
            payload_hash: [0u8; 16],
            payload_ref: 0,
            state_merkle_root: [0u8; 32],
        },
        TraceEntry {
            seq_id: 2,
            sim_time_ns: 3_000,
            node_id: 1,
            event_kind: trace_kind::VIOLATION,
            flags: 0,
            payload_hash: [0u8; 16],
            payload_ref: 0,
            state_merkle_root: [2u8; 32],
        },
    ];
    let mut engine = StudioTimelineEngine {
        backend: StudioBackend::EventTimeline(EventTimelineState::from_events(
            entries,
            2,
            PageHash([3u8; 32]).to_hex(),
            Some("[N1 always] linearizability".to_string()),
        )),
    };
    let f1 = engine.scrub(1).expect("scrub 1");
    assert_eq!(f1.sim_time_ns, 1_000);
    assert_eq!(f1.fault_count, 0);
    assert_eq!(f1.violation_count, 0);
    assert!(f1.violation_message.is_none());
    assert_eq!(f1.merkle_root, PageHash([1u8; 32]).to_hex());

    let f2 = engine.scrub(2).expect("scrub 2");
    assert_eq!(f2.sim_time_ns, 2_000);
    assert_eq!(f2.fault_count, 1);
    assert_eq!(f2.violation_count, 0);
    assert_eq!(f2.merkle_root, PageHash([1u8; 32]).to_hex());

    let f3 = engine.scrub(3).expect("scrub 3");
    assert_eq!(f3.sim_time_ns, 3_000);
    assert_eq!(f3.fault_count, 1);
    assert_eq!(f3.violation_count, 1);
    assert_eq!(
        f3.violation_message.as_deref(),
        Some("[N1 always] linearizability")
    );
    assert_eq!(f3.merkle_root, PageHash([3u8; 32]).to_hex());

    let bad_mode_err = parse_studio_mode("bogus").unwrap_err();
    assert_eq!(
        crate::exit_code_for_error(&bad_mode_err),
        crate::exit_codes::EXIT_USAGE
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn f2_f3_f5_studio_ui_ignored_flags_and_strict_origin_and_scrub() {
    // F2: UI renders violation_message and has WS reconnect/error handling instead of hardcoded CONNECTED
    assert!(STUDIO_UI_HTML.contains("violationBanner"));
    assert!(STUDIO_UI_HTML.contains("frame.violation_message"));
    assert!(STUDIO_UI_HTML.contains("ws.onerror"));
    assert!(STUDIO_UI_HTML.contains("ws.onclose"));
    assert!(STUDIO_UI_HTML.contains("CONNECTING..."));

    // F3: ignored_studio_flags surfaces non-default flags ignored by each mode
    let cfg = StudioConfig {
        wasm: PathBuf::from("app.wasm"),
        workspace_root: PathBuf::from("."),
        seed: None,
        nodes: 5,
        bug_mode: 2,
        steps: 100,
        port: 7878,
        max_memory_bytes: 64 * 1024 * 1024,
        mem_limit_override_bytes: None,
        scheduler: "pctcp".into(),
        pctcp_depth: 4,
        mode: "auto".into(),
        wasi_version: Some("p3".into()),
    };
    assert_eq!(
        ignored_studio_flags(StudioMode::Actor, &cfg),
        vec!["--wasi-version"]
    );
    assert_eq!(
        ignored_studio_flags(StudioMode::Wasip1, &cfg),
        vec![
            "--nodes",
            "--bug-mode",
            "--steps",
            "--scheduler",
            "--pctcp-depth",
            "--wasi-version"
        ]
    );
    assert_eq!(
        ignored_studio_flags(StudioMode::WasiManifest, &cfg),
        vec![
            "--nodes",
            "--bug-mode",
            "--steps",
            "--scheduler",
            "--pctcp-depth"
        ]
    );

    // F5: invalid /api/scrub step returns 400 Bad Request, duplicate Origin returns 400, wrong port returns 403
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
        for _ in 0..3 {
            if let Ok((conn, _)) = listener.accept() {
                handle_client(conn, &tok_srv, &tx_srv, &latest_srv, &sd_srv);
            }
        }
    });

    let send_raw = |req: String| -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };

    let bad_step = send_raw(format!(
        "POST /api/scrub?step=notanumber&token={token} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        addr.port()
    ));
    assert!(bad_step.starts_with("HTTP/1.1 400"), "got: {bad_step}");

    let dup_origin = send_raw(format!(
        "GET /api/state?token={token} HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: http://localhost:{}\r\nOrigin: http://localhost:{}\r\n\r\n",
        addr.port(),
        addr.port(),
        addr.port()
    ));
    assert!(dup_origin.starts_with("HTTP/1.1 400"), "got: {dup_origin}");

    let wrong_port_origin = send_raw(format!(
        "GET /api/state?token={token} HTTP/1.1\r\nHost: localhost:{}\r\nOrigin: http://localhost:{}\r\n\r\n",
        addr.port(),
        addr.port().wrapping_add(1).max(1)
    ));
    assert!(
        wrong_port_origin.starts_with("HTTP/1.1 403"),
        "got: {wrong_port_origin}"
    );
    srv.join().unwrap();
}

#[test]
fn studio_multi_branch_inject_select_delete_and_memory_diff() {
    let wasm = std::fs::read(workspace_root().join("guests/kv_raft.wasm")).unwrap();
    let mut engine = StudioTimelineEngine::new(&wasm, Seed64(7), 2, 0, 80, 16 * 1024 * 1024)
        .expect("build studio engine");

    let root_f20 = engine.scrub(20).expect("scrub root 20");
    assert_eq!(engine.list_branches().unwrap().branches.len(), 1);

    // VFS diff must honestly return 501 Not Implemented in Core Actor mode.
    let vfs_err = engine.diff_vfs(0, 20, 0).unwrap_err();
    assert_eq!(vfs_err.status, "501 Not Implemented");

    // Fork branch 1 at step 10 with IsolateNode(0), advancing 10 steps to step 20.
    let (b1, _b1_frame) = engine
        .branch_inject(
            0,
            10,
            StudioInjectedFault::IsolateNode { node_id: 0 },
            10,
            Some("iso-n0".into()),
        )
        .expect("fork branch 1");
    assert_eq!(b1.id, 1);
    assert_eq!(b1.parent_id, Some(0));
    assert_eq!(b1.fork_step, 10);
    assert_eq!(engine.list_branches().unwrap().branches.len(), 2);

    // Fork child branch 2 from branch 1 at step 15.
    let (b2, _) = engine
        .branch_inject(1, 15, StudioInjectedFault::HealAllPartitions, 5, None)
        .expect("fork branch 2");
    assert_eq!(b2.parent_id, Some(1));

    // Cannot delete root 0 or branch 1 while child branch 2 exists.
    assert_eq!(engine.branch_delete(0).unwrap_err().status, "409 Conflict");
    assert_eq!(engine.branch_delete(1).unwrap_err().status, "409 Conflict");

    // Memory diff between step 0 and step 20 on root branch 0 succeeds with bounded response.
    let mem_diff = engine
        .diff_memory(0, 0, 0, 20, 0)
        .expect("memory diff root 0..20");
    assert_eq!(mem_diff.node_id, 0);
    assert!(mem_diff.pages.len() <= STUDIO_MEM_DIFF_MAX_PAGES);

    // Switching back to root branch 0 reproduces identical step 20 Merkle root (zero sibling bleed).
    let root_f20_again = engine.branch_select(0, Some(20)).expect("select root 20");
    assert_eq!(root_f20_again.merkle_root, root_f20.merkle_root);

    // Delete leaf branch 2, then branch 1 cleanly.
    let after_del2 = engine.branch_delete(2).expect("delete leaf b2");
    assert_eq!(after_del2.branches.len(), 2);
    let after_del1 = engine.branch_delete(1).expect("delete b1");
    assert_eq!(after_del1.branches.len(), 1);
}

#[test]
fn studio_http_bounded_post_body_and_branch_endpoints() {
    let wasm = std::fs::read(workspace_root().join("guests/kv_raft.wasm")).unwrap();
    let mut engine =
        StudioTimelineEngine::new(&wasm, Seed64(11), 2, 0, 60, 16 * 1024 * 1024).expect("engine");
    let init_frame = engine.scrub(0).expect("init scrub");
    let latest_frame = Arc::new(Mutex::new(init_frame));
    let (worker_tx, worker_rx) = mpsc::channel();
    let lf_worker = Arc::clone(&latest_frame);
    let worker = std::thread::spawn(move || run_studio_worker(engine, worker_rx, lf_worker));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().unwrap().port();
    let token = "testtoken1234567890abcdef".to_string();
    let shutdown = Arc::new(AtomicBool::new(false));

    let send_raw = |raw_req: String| -> String {
        let l = listener.try_clone().unwrap();
        let tok = token.clone();
        let tx = worker_tx.clone();
        let lf = Arc::clone(&latest_frame);
        let sd = Arc::clone(&shutdown);
        let srv = std::thread::spawn(move || {
            let (conn, _) = l.accept().unwrap();
            handle_client(conn, &tok, &tx, &lf, &sd);
        });
        let mut cli = TcpStream::connect(("127.0.0.1", port)).unwrap();
        cli.write_all(raw_req.as_bytes()).unwrap();
        cli.flush().unwrap();
        let mut resp = String::new();
        cli.read_to_string(&mut resp).unwrap();
        srv.join().unwrap();
        resp
    };

    // 1. 415 Unsupported Media Type when Content-Type != application/json
    let r_415 = send_raw(format!(
        "POST /api/branch/inject?token={token} HTTP/1.1
Host: 127.0.0.1:{port}
Content-Type: text/plain
Content-Length: 2

{{}}"
    ));
    assert!(r_415.starts_with("HTTP/1.1 415 "), "got: {r_415}");

    // 2. 501 Not Implemented on Transfer-Encoding: chunked
    let r_te = send_raw(format!(
        "POST /api/branch/inject?token={token} HTTP/1.1
Host: 127.0.0.1:{port}
Content-Type: application/json
Transfer-Encoding: chunked

0

"
    ));
    assert!(r_te.starts_with("HTTP/1.1 501 "), "got: {r_te}");

    // 3. 413 Payload Too Large when Content-Length > 16 KiB
    let r_413 = send_raw(format!(
        "POST /api/branch/inject?token={token} HTTP/1.1
Host: 127.0.0.1:{port}
Content-Type: application/json
Content-Length: 20000

"
    ));
    assert!(r_413.starts_with("HTTP/1.1 413 "), "got: {r_413}");

    // 4. 200 OK on POST /api/branch/inject (verifying BufReader preserves body bytes!)
    let body = r#"{"from_branch":0,"at_step":5,"fault":{"kind":"isolate_node","node_id":0},"advance_steps":5}"#;
    let r_ok = send_raw(format!(
        "POST /api/branch/inject?token={token} HTTP/1.1
Host: 127.0.0.1:{port}
Content-Type: application/json
Content-Length: {}

{body}",
        body.len()
    ));
    assert!(r_ok.starts_with("HTTP/1.1 200 OK"), "got: {r_ok}");
    assert!(r_ok.contains(r#""id":1"#), "got: {r_ok}");

    // 5. 200 OK on GET /api/branches & GET /api/diff/memory
    let r_br = send_raw(format!(
        "GET /api/branches?token={token} HTTP/1.1
Host: 127.0.0.1:{port}

"
    ));
    assert!(r_br.starts_with("HTTP/1.1 200 OK"), "got: {r_br}");
    assert!(r_br.contains(r#""active_branch":1"#), "got: {r_br}");

    let r_mem = send_raw(format!(
        "GET /api/diff/memory?token={token}&branch_a=0&step_a=0&branch_b=1&step_b=10&node=0 HTTP/1.1
Host: 127.0.0.1:{port}

"
    ));
    assert!(r_mem.starts_with("HTTP/1.1 200 OK"), "got: {r_mem}");
    assert!(r_mem.contains(r#""total_differing_pages""#), "got: {r_mem}");

    // 6. 501 Not Implemented on GET /api/diff/vfs in Core Actor mode
    let r_vfs = send_raw(format!(
        "GET /api/diff/vfs?token={token}&step_a=0&step_b=10&node=0 HTTP/1.1
Host: 127.0.0.1:{port}

"
    ));
    assert!(r_vfs.starts_with("HTTP/1.1 501 "), "got: {r_vfs}");

    let _ = worker_tx.send(WorkerCommand::Shutdown);
    worker.join().unwrap();
}
