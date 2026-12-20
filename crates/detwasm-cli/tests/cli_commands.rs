use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let id = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "detwasm_cli_e2e_{}_{}_{}",
        tag,
        std::process::id(),
        id
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf()
}

fn detwasm_bin() -> &'static str {
    env!("CARGO_BIN_EXE_detwasm")
}

#[test]
fn cli_run_and_diff_determinism() {
    let tmp = temp_test_dir("run_diff");
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    let t1 = tmp.join("seed1.dettrace");
    let t2 = tmp.join("seed2.dettrace");

    let out1 = Command::new(detwasm_bin())
        .args([
            "run",
            wasm.to_str().unwrap(),
            "--seed",
            "1",
            "--steps",
            "200",
            "--check-determinism",
            "--trace",
            t1.to_str().unwrap(),
        ])
        .output()
        .expect("run seed 1");
    assert!(
        out1.status.code() == Some(0) || out1.status.code() == Some(10),
        "unexpected exit: {:?} stderr={}",
        out1.status.code(),
        String::from_utf8_lossy(&out1.stderr)
    );
    assert!(t1.exists());

    let out2 = Command::new(detwasm_bin())
        .args([
            "run",
            wasm.to_str().unwrap(),
            "--seed",
            "2",
            "--steps",
            "200",
            "--trace",
            t2.to_str().unwrap(),
        ])
        .output()
        .expect("run seed 2");
    assert!(out2.status.code() == Some(0) || out2.status.code() == Some(10));
    assert!(t2.exists());

    let same = Command::new(detwasm_bin())
        .args(["diff", t1.to_str().unwrap(), t1.to_str().unwrap()])
        .output()
        .expect("diff identical");
    assert_eq!(same.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&same.stdout).contains("IDENTICAL"));

    let diff = Command::new(detwasm_bin())
        .args(["diff", t1.to_str().unwrap(), t2.to_str().unwrap()])
        .output()
        .expect("diff divergent");
    assert_eq!(diff.status.code(), Some(13));
    assert!(String::from_utf8_lossy(&diff.stdout).contains("DIVERGENCE"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_swarm_shrink_and_replay_pipeline() {
    let tmp = temp_test_dir("swarm_shrink");
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    let fail_repro = tmp.join("fail.detrepro");
    let min_repro = tmp.join("min.detrepro");

    let swarm = Command::new(detwasm_bin())
        .args([
            "swarm",
            wasm.to_str().unwrap(),
            "--base-seed",
            "80",
            "--seeds",
            "50",
            "-j",
            "2",
            "--stop-on-first",
            "--out",
            fail_repro.to_str().unwrap(),
        ])
        .output()
        .expect("run swarm");
    assert_eq!(swarm.status.code(), Some(10));
    assert!(fail_repro.exists());

    let shrink = Command::new(detwasm_bin())
        .args([
            "shrink",
            fail_repro.to_str().unwrap(),
            "-o",
            min_repro.to_str().unwrap(),
        ])
        .output()
        .expect("run shrink");
    assert_eq!(
        shrink.status.code(),
        Some(0),
        "shrink stderr={}",
        String::from_utf8_lossy(&shrink.stderr)
    );
    assert!(min_repro.exists());

    let replay = Command::new(detwasm_bin())
        .args(["replay", min_repro.to_str().unwrap()])
        .output()
        .expect("run replay");
    assert_eq!(replay.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&replay.stdout).contains("REPRODUCED"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_cluster_swarm_portable_shrink_and_fuzz_faults() {
    let tmp = temp_test_dir("cluster_e2e");
    let other_dir = tmp.join("shrunk_dir");
    std::fs::create_dir_all(&other_dir).expect("create shrunk_dir");

    let kv_src = workspace_root().join("guests/wasip2_kv_service/src/main.rs");
    let kv_wasm = tmp.join("kv_service.wasm");
    let compile = Command::new("rustc")
        .args([
            "--edition=2021",
            "--target=wasm32-wasip2",
            "-O",
            kv_src.to_str().unwrap(),
            "-o",
            kv_wasm.to_str().unwrap(),
        ])
        .output()
        .expect("compile wasip2_kv_service");
    assert!(
        compile.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    // Copy sample manifests into tmp alongside kv_service.wasm so relative paths work.
    let buggy_src = workspace_root().join("guests/wasip2_kv_service/cluster_buggy.json");
    let fixed_src = workspace_root().join("guests/wasip2_kv_service/cluster_fixed.json");
    let buggy_manifest = tmp.join("cluster_buggy.json");
    let fixed_manifest = tmp.join("cluster_fixed.json");
    std::fs::copy(&buggy_src, &buggy_manifest).expect("copy buggy manifest");
    std::fs::copy(&fixed_src, &fixed_manifest).expect("copy fixed manifest");

    // 1. Multi-seed swarm catches NON-LINEARIZABLE and shrinks 5 -> 1 into a different dir.
    let min_manifest = other_dir.join("min_cluster.json");
    let swarm = Command::new(detwasm_bin())
        .args([
            "cluster",
            buggy_manifest.to_str().unwrap(),
            "--seeds",
            "4",
            "-j",
            "2",
            "--stop-on-first",
            "--check-determinism",
            "--shrink-out",
            min_manifest.to_str().unwrap(),
        ])
        .output()
        .expect("cluster swarm");
    assert_eq!(
        swarm.status.code(),
        Some(10),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&swarm.stdout),
        String::from_utf8_lossy(&swarm.stderr)
    );
    assert!(min_manifest.exists());

    // 2. Replaying the shrunk manifest from another directory reproduces NON-LINEARIZABLE.
    let replay = Command::new(detwasm_bin())
        .args([
            "cluster",
            min_manifest.to_str().unwrap(),
            "--check-determinism",
        ])
        .output()
        .expect("replay shrunk cluster");
    assert_eq!(replay.status.code(), Some(10));
    assert!(
        String::from_utf8_lossy(&replay.stdout).contains("VIOLATION: NON-LINEARIZABLE"),
        "stdout={}",
        String::from_utf8_lossy(&replay.stdout)
    );

    // 3. Fixed manifest passes multi-seed swarm cleanly.
    let fixed = Command::new(detwasm_bin())
        .args([
            "cluster",
            fixed_manifest.to_str().unwrap(),
            "--seeds",
            "2",
            "-j",
            "2",
            "--check-determinism",
        ])
        .output()
        .expect("cluster fixed");
    assert_eq!(
        fixed.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&fixed.stdout),
        String::from_utf8_lossy(&fixed.stderr)
    );

    // 4. Zero-fault manifest with --fuzz-faults autonomously catches and shrinks a violation.
    let mut zero_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&buggy_manifest).unwrap()).unwrap();
    zero_json["faults"] = serde_json::json!([]);
    let zero_manifest = tmp.join("cluster_zero.json");
    std::fs::write(
        &zero_manifest,
        serde_json::to_string_pretty(&zero_json).unwrap(),
    )
    .unwrap();
    let min_fuzzed = other_dir.join("min_fuzzed.json");
    let fuzz = Command::new(detwasm_bin())
        .args([
            "cluster",
            zero_manifest.to_str().unwrap(),
            "--seeds",
            "12",
            "-j",
            "2",
            "--stop-on-first",
            "--fuzz-faults",
            "4",
            "--fuzz-window-ms",
            "80",
            "--check-determinism",
            "--shrink-out",
            min_fuzzed.to_str().unwrap(),
        ])
        .output()
        .expect("cluster fuzz");
    assert_eq!(fuzz.status.code(), Some(10));
    assert!(min_fuzzed.exists());

    let replay_fuzzed = Command::new(detwasm_bin())
        .args([
            "cluster",
            min_fuzzed.to_str().unwrap(),
            "--check-determinism",
        ])
        .output()
        .expect("replay fuzzed");
    assert_eq!(replay_fuzzed.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&replay_fuzzed.stdout).contains("VIOLATION:"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_cluster_wasip3_manifest_shrink_and_fixed() {
    let tmp = temp_test_dir("cluster_p3_e2e");
    let other_dir = tmp.join("shrunk_dir");
    std::fs::create_dir_all(&other_dir).expect("create shrunk_dir");

    let kv_src = workspace_root().join("guests/wasip2_kv_service/src/main.rs");
    let kv_wasm = tmp.join("kv_service.wasm");
    let compile = Command::new("rustc")
        .args([
            "--edition=2021",
            "--target=wasm32-wasip3",
            "-O",
            kv_src.to_str().unwrap(),
            "-o",
            kv_wasm.to_str().unwrap(),
        ])
        .output()
        .expect("compile wasip2_kv_service to wasm32-wasip3");
    assert!(
        compile.status.success(),
        "rustc wasm32-wasip3 failed: {}",
        String::from_utf8_lossy(&compile.stderr)
    );

    let buggy_manifest = tmp.join("cluster_buggy.json");
    let fixed_manifest = tmp.join("cluster_fixed.json");
    std::fs::copy(
        workspace_root().join("guests/wasip2_kv_service/cluster_buggy.json"),
        &buggy_manifest,
    )
    .unwrap();
    std::fs::copy(
        workspace_root().join("guests/wasip2_kv_service/cluster_fixed.json"),
        &fixed_manifest,
    )
    .unwrap();

    let min_manifest = other_dir.join("min_p3.json");
    let buggy = Command::new(detwasm_bin())
        .args([
            "cluster",
            buggy_manifest.to_str().unwrap(),
            "--wasi",
            "p3",
            "--check-determinism",
            "--shrink-out",
            min_manifest.to_str().unwrap(),
        ])
        .output()
        .expect("cluster p3 buggy");
    assert_eq!(
        buggy.status.code(),
        Some(10),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&buggy.stdout),
        String::from_utf8_lossy(&buggy.stderr)
    );
    assert!(min_manifest.exists());

    // Shrunk manifest preserves `wasi_version: "p3"` so replay needs no --wasi flag.
    let replay = Command::new(detwasm_bin())
        .args([
            "cluster",
            min_manifest.to_str().unwrap(),
            "--check-determinism",
        ])
        .output()
        .expect("replay shrunk p3");
    assert_eq!(replay.status.code(), Some(10));
    assert!(String::from_utf8_lossy(&replay.stdout).contains("VIOLATION: NON-LINEARIZABLE"));

    let fixed = Command::new(detwasm_bin())
        .args([
            "cluster",
            fixed_manifest.to_str().unwrap(),
            "--wasi",
            "p3",
            "--check-determinism",
        ])
        .output()
        .expect("cluster p3 fixed");
    assert_eq!(
        fixed.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&fixed.stdout),
        String::from_utf8_lossy(&fixed.stderr)
    );

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_version_and_help_flags_succeed() {
    let ver = Command::new(detwasm_bin())
        .arg("--version")
        .output()
        .expect("detwasm --version");
    assert!(ver.status.success());
    assert!(String::from_utf8_lossy(&ver.stdout).contains("detwasm"));

    let help = Command::new(detwasm_bin())
        .arg("--help")
        .output()
        .expect("detwasm --help");
    assert!(help.status.success());
    let help_out = String::from_utf8_lossy(&help.stdout);
    for sub in [
        "run", "swarm", "shrink", "replay", "diff", "wasip1", "wasip2", "wasip3", "cluster",
    ] {
        assert!(
            help_out.contains(sub),
            "missing subcommand `{sub}` in --help"
        );
    }
}

#[test]
fn cli_wasip1_runs_core_module_with_determinism_check() {
    let tmp = temp_test_dir("wasip1_cli");
    let wasm = tmp.join("minimal_p1.wasm");
    // Minimal valid WASI Preview 1 core module exporting `memory` (1 page) and `_start () -> ()`.
    let minimal_wasip1: &[u8] = &[
        0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + v1
        0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // Type section: () -> ()
        0x03, 0x02, 0x01, 0x00, // Function section: func 0 -> type 0
        0x05, 0x03, 0x01, 0x00, 0x01, // Memory section: 1 page
        0x07, 0x13, 0x02, // Export section: 2 exports
        0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x06, b'_', b's', b't', b'a', b'r',
        b't', 0x00, 0x00, 0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // Code section: empty body
    ];
    std::fs::write(&wasm, minimal_wasip1).unwrap();

    let out = Command::new(detwasm_bin())
        .args([
            "wasip1",
            wasm.to_str().unwrap(),
            "--seed",
            "7",
            "--check-determinism",
        ])
        .output()
        .expect("run detwasm wasip1");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_shrink_rejects_zero_snap_interval_and_missing_repro() {
    // Passing --snap-interval 0 to shrink must be rejected cleanly by clap.
    let bad_zero = Command::new(detwasm_bin())
        .args([
            "shrink",
            "nonexistent.detrepro",
            "-o",
            "/tmp/detwasm_unused.detrepro",
            "--snap-interval",
            "0",
        ])
        .output()
        .expect("shrink --snap-interval 0");
    assert!(!bad_zero.status.success());
    let stderr = String::from_utf8_lossy(&bad_zero.stderr);
    assert!(
        stderr.contains("snap-interval") || stderr.contains("1.."),
        "expected clap range error for --snap-interval 0, got: {stderr}"
    );

    // Passing a missing .detrepro path must exit non-zero cleanly without panicking.
    let missing = Command::new(detwasm_bin())
        .args(["replay", "/nonexistent/detwasm_missing.detrepro"])
        .output()
        .expect("replay missing");
    assert!(!missing.status.success());
}

#[test]
fn cli_replay_perfetto_probe_and_trace_subcommand_pipeline() {
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    assert!(wasm.exists(), "missing guests/kv_raft.wasm");
    let tmp = temp_test_dir("perfetto_probe_cli");
    let repro = tmp.join("bug.detrepro");
    let trace_path = tmp.join("run.dettrace");
    let pf_from_replay = tmp.join("replay.pftrace");
    let pf_from_trace = tmp.join("trace.pftrace");
    let probe_json = tmp.join("probes.json");

    // 1. Find a failing seed via swarm and save .detrepro
    let swarm = Command::new(detwasm_bin())
        .args([
            "swarm",
            wasm.to_str().unwrap(),
            "--base-seed",
            "80",
            "--seeds",
            "50",
            "--steps",
            "600",
            "--stop-on-first",
            "--out",
            repro.to_str().unwrap(),
        ])
        .output()
        .expect("swarm");
    assert_eq!(swarm.status.code(), Some(10));
    assert!(repro.exists());

    // 2. Replay plain to capture baseline merkle root + .dettrace + .pftrace
    let rep_plain = Command::new(detwasm_bin())
        .args([
            "replay",
            repro.to_str().unwrap(),
            "--trace",
            trace_path.to_str().unwrap(),
            "--perfetto",
            pf_from_replay.to_str().unwrap(),
        ])
        .output()
        .expect("replay plain");
    assert_eq!(rep_plain.status.code(), Some(10));
    let plain_stdout = String::from_utf8_lossy(&rep_plain.stdout);
    let plain_merkle = plain_stdout
        .split("merkle=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();

    // Verify Perfetto TracePacket.zstd_compressed_packets (field 133) envelope around Zstd payload
    let pf_bytes = std::fs::read(&pf_from_replay).unwrap();
    assert!(pf_bytes.len() > 16);
    assert_eq!(pf_bytes[0], 0x0A, "outer Trace.packet field 1 wire type 2");
    assert!(
        pf_bytes.windows(4).any(|w| w == [0x28, 0xB5, 0x2F, 0xFD]),
        "expected embedded zstd frame inside TracePacket.zstd_compressed_packets"
    );

    // 3. Replay with host-side --probe + --probe-mem and verify zero merkle perturbation
    let rep_probed = Command::new(detwasm_bin())
        .args([
            "replay",
            repro.to_str().unwrap(),
            "--probe",
            "1..=5",
            "--probe-mem",
            "0:0:16",
            "--probe-out",
            probe_json.to_str().unwrap(),
        ])
        .output()
        .expect("replay probed");
    assert_eq!(rep_probed.status.code(), Some(10));
    let probed_stdout = String::from_utf8_lossy(&rep_probed.stdout);
    let probed_merkle = probed_stdout
        .split("merkle=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert_eq!(
        plain_merkle, probed_merkle,
        "host-side probing perturbed replay"
    );
    let probes: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&probe_json).unwrap()).unwrap();
    assert!(!probes.as_array().unwrap().is_empty());

    // 4. Convert .dettrace -> .pftrace via `detwasm trace --perfetto` and assert byte-exact match
    let tr = Command::new(detwasm_bin())
        .args([
            "trace",
            trace_path.to_str().unwrap(),
            "--perfetto",
            pf_from_trace.to_str().unwrap(),
        ])
        .output()
        .expect("detwasm trace --perfetto");
    assert_eq!(tr.status.code(), Some(0));
    assert_eq!(pf_bytes, std::fs::read(&pf_from_trace).unwrap());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_run_pctcp_scheduler_and_trace_export_json() {
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    assert!(wasm.exists(), "missing guests/kv_raft.wasm");
    let tmp = temp_test_dir("pctcp_trace_json");
    let trace_path = tmp.join("pctcp.dettrace");
    let json_path = tmp.join("pctcp.json");

    let run = Command::new(detwasm_bin())
        .args([
            "run",
            wasm.to_str().unwrap(),
            "--seed",
            "42",
            "--steps",
            "120",
            "--scheduler",
            "pctcp",
            "--pctcp-depth",
            "3",
            "--trace",
            trace_path.to_str().unwrap(),
        ])
        .output()
        .expect("run pctcp");
    assert!(
        matches!(run.status.code(), Some(0) | Some(10)),
        "unexpected pctcp exit: {:?} stderr={}",
        run.status.code(),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(trace_path.exists());

    let tr = Command::new(detwasm_bin())
        .args([
            "trace",
            trace_path.to_str().unwrap(),
            "--export-json",
            json_path.to_str().unwrap(),
        ])
        .output()
        .expect("trace --export-json");
    assert_eq!(
        tr.status.code(),
        Some(0),
        "trace export-json failed: {}",
        String::from_utf8_lossy(&tr.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&json_path).unwrap()).unwrap();
    assert!(!parsed.as_array().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_doctor_reports_platform_and_snapshot_backend() {
    let out = Command::new(detwasm_bin())
        .arg("doctor")
        .output()
        .expect("run detwasm doctor");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("detwasm "));
    assert!(stdout.contains("snapshot_backend:"));
    assert!(stdout.contains("os_page_size:"));
}

#[test]
fn cli_guided_swarm_and_probdd_shrink_pipeline() {
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    assert!(wasm.exists(), "missing guests/kv_raft.wasm");
    let tmp = temp_test_dir("guided_probdd");
    let repro_path = tmp.join("guided.detrepro");
    let shrunk_path = tmp.join("shrunk_probdd.detrepro");

    let sw = Command::new(detwasm_bin())
        .args([
            "swarm",
            wasm.to_str().unwrap(),
            "--guided",
            "--base-seed",
            "1",
            "--seeds",
            "64",
            "-j",
            "4",
            "--steps",
            "400",
            "--stop-on-first",
            "--out",
            repro_path.to_str().unwrap(),
        ])
        .output()
        .expect("run guided swarm");
    assert_eq!(
        sw.status.code(),
        Some(10),
        "expected guided swarm to find seeded bug: stdout={} stderr={}",
        String::from_utf8_lossy(&sw.stdout),
        String::from_utf8_lossy(&sw.stderr)
    );
    let sw_stdout = String::from_utf8_lossy(&sw.stdout);
    assert!(sw_stdout.contains("guided_swarm "));
    assert!(repro_path.exists());

    let sh = Command::new(detwasm_bin())
        .args([
            "shrink",
            repro_path.to_str().unwrap(),
            "--shrinker",
            "probdd",
            "-o",
            shrunk_path.to_str().unwrap(),
            "--budget",
            "80",
        ])
        .output()
        .expect("run probdd shrink");
    assert_eq!(
        sh.status.code(),
        Some(0),
        "probdd shrink failed: {}",
        String::from_utf8_lossy(&sh.stderr)
    );
    assert!(shrunk_path.exists());
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_bisect_and_html_report_pinpoint_divergence() {
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    assert!(wasm.exists(), "missing guests/kv_raft.wasm");
    let tmp = temp_test_dir("bisect_html");
    let report_path = tmp.join("bisect.html");

    let out = Command::new(detwasm_bin())
        .args([
            "bisect",
            wasm.to_str().unwrap(),
            wasm.to_str().unwrap(),
            "--seed",
            "145",
            "--bug-mode-good",
            "0",
            "--bug-mode-bad",
            "1",
            "--steps",
            "260",
            "--html-report",
            report_path.to_str().unwrap(),
        ])
        .output()
        .expect("run detwasm bisect");
    assert_eq!(
        out.status.code(),
        Some(13),
        "expected bisect divergence between bug_mode 0 and 1: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("bisect DIVERGED"));
    assert!(stdout.contains("first_seq="));
    let html = std::fs::read_to_string(&report_path).expect("read html report");
    assert!(html.contains("<svg "));
    assert!(html.contains("DetWasm Audit Report"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_pathfinder_double_crash_catches_buggy_wal_and_verifies_fix() {
    let src = workspace_root().join("guests/wasip2_pathfinder_wal/src/main.rs");
    assert!(
        src.exists(),
        "missing guests/wasip2_pathfinder_wal/src/main.rs"
    );
    let tmp = temp_test_dir("pathfinder_wal_e2e");
    let wasm = tmp.join("pathfinder_wal.wasm");

    let rustc = Command::new("rustc")
        .args([
            "--edition=2024",
            "--target=wasm32-wasip2",
            "-O",
            src.to_str().unwrap(),
            "-o",
            wasm.to_str().unwrap(),
        ])
        .output()
        .expect("compile wasip2_pathfinder_wal");
    assert!(
        rustc.status.success(),
        "rustc failed: {}",
        String::from_utf8_lossy(&rustc.stderr)
    );

    // 1. Buggy recovery: passes single crash, caught failing on Double-Crash (pass=2)!
    let buggy = Command::new(detwasm_bin())
        .args([
            "pathfinder",
            wasm.to_str().unwrap(),
            "--seed",
            "42",
            "--workload-arg",
            "workload",
            "--recover-arg",
            "recover-buggy",
            "--max-cuts",
            "4",
            "--double-crash",
        ])
        .output()
        .expect("run detwasm pathfinder buggy");
    assert_eq!(
        buggy.status.code(),
        Some(10),
        "expected pathfinder double-crash to catch buggy recovery: stdout={} stderr={}",
        String::from_utf8_lossy(&buggy.stdout),
        String::from_utf8_lossy(&buggy.stderr)
    );
    let buggy_out = String::from_utf8_lossy(&buggy.stdout);
    assert!(buggy_out.contains("ALWAYS_VIOLATION:durability"));
    assert!(buggy_out.contains("[pass=2]"));

    // 2. Fixed atomic recovery: 0 failures across every single-crash and double-crash cut!
    let fixed = Command::new(detwasm_bin())
        .args([
            "pathfinder",
            wasm.to_str().unwrap(),
            "--seed",
            "42",
            "--workload-arg",
            "workload",
            "--recover-arg",
            "recover-fixed",
            "--max-cuts",
            "4",
            "--double-crash",
        ])
        .output()
        .expect("run detwasm pathfinder fixed");
    assert_eq!(
        fixed.status.code(),
        Some(0),
        "expected pathfinder double-crash to pass fixed recovery: stdout={} stderr={}",
        String::from_utf8_lossy(&fixed.stdout),
        String::from_utf8_lossy(&fixed.stderr)
    );
    let fixed_out = String::from_utf8_lossy(&fixed.stdout);
    assert!(fixed_out.contains("failures=0"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_guided_swarm_with_wasm_bytecode_edge_coverage() {
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    assert!(wasm.exists(), "missing guests/kv_raft.wasm");
    let out = Command::new(detwasm_bin())
        .args([
            "swarm",
            wasm.to_str().unwrap(),
            "--guided",
            "--coverage",
            "--base-seed",
            "1",
            "--seeds",
            "8",
            "-j",
            "2",
            "--steps",
            "200",
        ])
        .output()
        .expect("run guided coverage swarm");
    assert!(
        matches!(out.status.code(), Some(0) | Some(10)),
        "unexpected exit: {:?} stderr={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("cov_edges="),
        "expected cov_edges= in {stdout}"
    );
    assert!(
        stdout.contains("champions="),
        "expected champions= in {stdout}"
    );
}

#[test]
fn cli_blame_and_explore_on_real_raft_wasm() {
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    // 1. Explore with BFS + Merkle state deduplication directly over kv_raft.wasm
    let explore_out = Command::new(detwasm_bin())
        .args([
            "explore",
            "--wasm",
            wasm.to_str().unwrap(),
            "--seed",
            "1",
            "--nodes",
            "3",
            "--bug-mode",
            "1",
            "--strategy",
            "bfs",
            "--max-depth",
            "4",
            "--branch-factor",
            "3",
            "--stride-steps",
            "80",
            "--max-states",
            "40",
        ])
        .output()
        .expect("run detwasm explore");
    let explore_stdout = String::from_utf8_lossy(&explore_out.stdout);
    let explore_stderr = String::from_utf8_lossy(&explore_out.stderr);
    assert!(
        explore_stdout.contains("EXPLORE strategy=Bfs"),
        "expected EXPLORE header, stdout={explore_stdout} stderr={explore_stderr}"
    );
    assert!(
        explore_stdout.contains("cow_restores="),
        "expected CoW restore count, stdout={explore_stdout}"
    );

    // 2. Run `detwasm blame` counterfactual causality on real failing seed 145 of kv_raft.wasm
    let blame_out = Command::new(detwasm_bin())
        .args([
            "blame",
            "--wasm",
            wasm.to_str().unwrap(),
            "--seed",
            "145",
            "--nodes",
            "3",
            "--steps",
            "200",
            "--bug-mode",
            "1",
            "--checkpoints",
            "5",
            "--branches",
            "8",
        ])
        .output()
        .expect("run detwasm blame");
    let blame_stdout = String::from_utf8_lossy(&blame_out.stdout);
    let blame_stderr = String::from_utf8_lossy(&blame_out.stderr);
    assert!(
        blame_stdout.contains("BLAME seed=145 failure_step=")
            && blame_stdout.contains("causal_window=")
            && blame_stdout.contains("causal_diff node="),
        "expected BLAME causal curve and memory diffs, stdout={blame_stdout} stderr={blame_stderr}"
    );
    assert_eq!(blame_out.status.code(), Some(10));
}

#[test]
fn cli_v04_init_validate_inspect_completions_sarif_and_triage_bundle() {
    let tmp = temp_test_dir("v04_cli_tools");
    let starter = tmp.join("starter");

    // 1. `detwasm init` scaffolds starter Cargo.toml, src/main.rs, and cluster.json.
    let init = Command::new(detwasm_bin())
        .args(["init", starter.to_str().unwrap()])
        .output()
        .expect("detwasm init");
    assert_eq!(
        init.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&init.stderr)
    );
    let manifest = starter.join("cluster.json");
    assert!(manifest.exists());
    assert!(starter.join("src/main.rs").exists());

    // 2. `detwasm validate` validates the scaffolded cluster manifest (which uses valid `fuel`),
    //    and rejects manifests containing unknown/misspelled fields like `fuel_budget`.
    let validate = Command::new(detwasm_bin())
        .args(["validate", manifest.to_str().unwrap()])
        .output()
        .expect("detwasm validate");
    assert_eq!(validate.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&validate.stdout).contains("VALID manifest="));

    let bad_manifest = tmp.join("bad_cluster.json");
    let bad_text = std::fs::read_to_string(&manifest)
        .unwrap()
        .replace("\"fuel\":", "\"fuel_budget\":");
    std::fs::write(&bad_manifest, bad_text).unwrap();
    let bad_validate = Command::new(detwasm_bin())
        .args(["validate", bad_manifest.to_str().unwrap()])
        .output()
        .expect("detwasm validate bad manifest");
    assert_ne!(
        bad_validate.status.code(),
        Some(0),
        "unknown field `fuel_budget` must be rejected by detwasm validate"
    );

    // 3. `detwasm completions` supports bash, zsh, fish, and powershell.
    for sh in ["bash", "zsh", "fish", "powershell"] {
        let comp = Command::new(detwasm_bin())
            .args(["completions", sh])
            .output()
            .expect("detwasm completions");
        assert_eq!(comp.status.code(), Some(0), "completions {sh} failed");
        assert!(
            String::from_utf8_lossy(&comp.stdout).contains("detwasm"),
            "missing detwasm in {sh} completions"
        );
    }

    // 4. `detwasm swarm --mem-limit-mib 32 --sarif ... --triage-bundle ... --out ...`
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    let repro = tmp.join("v2.detrepro");
    let sarif_path = tmp.join("report.sarif.json");
    let triage_path = tmp.join("triage.json");
    let sw = Command::new(detwasm_bin())
        .args([
            "--mem-limit-mib",
            "32",
            "swarm",
            wasm.to_str().unwrap(),
            "--base-seed",
            "80",
            "--seeds",
            "50",
            "-j",
            "2",
            "--stop-on-first",
            "--out",
            repro.to_str().unwrap(),
            "--sarif",
            sarif_path.to_str().unwrap(),
            "--triage-bundle",
            triage_path.to_str().unwrap(),
        ])
        .output()
        .expect("swarm with sarif/triage");
    assert_eq!(sw.status.code(), Some(10));

    let sarif_doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sarif_path).unwrap()).unwrap();
    assert_eq!(sarif_doc["version"], "2.1.0");
    assert_eq!(
        sarif_doc["runs"][0]["tool"]["driver"]["rules"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert!(
        !sarif_doc["runs"][0]["results"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    let triage_raw = std::fs::read(&triage_path).unwrap();
    assert!(triage_raw.len() <= detwasm_cli::triage::MAX_TRIAGE_BUNDLE_BYTES);
    let triage_doc: serde_json::Value = serde_json::from_slice(&triage_raw).unwrap();
    assert_eq!(triage_doc["schema_version"], 2);

    // 5. `detwasm inspect` handles `.wasm` and `.detrepro` (schema v2) in both text and JSON modes.
    let insp_wasm = Command::new(detwasm_bin())
        .args(["inspect", wasm.to_str().unwrap(), "--json"])
        .output()
        .expect("inspect wasm");
    assert_eq!(insp_wasm.status.code(), Some(0));
    let wasm_meta: serde_json::Value =
        serde_json::from_slice(&insp_wasm.stdout).expect("parse wasm inspect json");
    assert_eq!(wasm_meta["kind"], "wasm_core_module");

    let insp_repro = Command::new(detwasm_bin())
        .args(["inspect", repro.to_str().unwrap(), "--json"])
        .output()
        .expect("inspect repro");
    assert_eq!(insp_repro.status.code(), Some(0));
    let repro_meta: serde_json::Value =
        serde_json::from_slice(&insp_repro.stdout).expect("parse repro inspect json");
    assert_eq!(repro_meta["kind"], "detrepro");
    assert_eq!(repro_meta["schema_version"], 2);

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn cli_replay_verbose_sink_verifies_trace_hash_and_rejects_mismatch() {
    let tmp = temp_test_dir("verbose_sink_replay");
    let wasm = workspace_root().join("guests/kv_raft.wasm");
    let repro = tmp.join("fail.detrepro");
    let sink = tmp.join("verbose.ndjson");

    let sw = Command::new(detwasm_bin())
        .args([
            "swarm",
            wasm.to_str().unwrap(),
            "--base-seed",
            "80",
            "--seeds",
            "50",
            "-j",
            "2",
            "--stop-on-first",
            "--out",
            repro.to_str().unwrap(),
        ])
        .output()
        .expect("run detwasm swarm");
    assert_eq!(sw.status.code(), Some(10));
    assert!(repro.exists());

    // 1. Replay with --verbose-sink succeeds and writes structured NDJSON with verified trace_hash.
    let rep = Command::new(detwasm_bin())
        .args([
            "replay",
            repro.to_str().unwrap(),
            "--verbose-sink",
            sink.to_str().unwrap(),
        ])
        .output()
        .expect("run detwasm replay --verbose-sink");
    assert_eq!(
        rep.status.code(),
        Some(10),
        "stderr={}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let rep_stdout = String::from_utf8_lossy(&rep.stdout);
    assert!(
        rep_stdout.contains("verbose_sink exported=") && rep_stdout.contains("verified"),
        "stdout={rep_stdout}"
    );
    let ndjson = std::fs::read_to_string(&sink).expect("read verbose sink");
    let first_line = ndjson.lines().next().expect("non-empty ndjson");
    let parsed: serde_json::Value = serde_json::from_str(first_line).expect("valid ndjson line");
    assert!(parsed.get("seq_id").is_some());
    assert!(parsed.get("event_name").is_some());
    assert!(parsed.get("trace_hash").is_some());

    // 2. Corrupting trace_hash in the .detrepro must fail strict trace_hash verification.
    let mut art_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&repro).unwrap()).unwrap();
    art_json["trace_hash"] = serde_json::Value::String("00".repeat(32));
    let bad_repro = tmp.join("bad_trace_hash.detrepro");
    std::fs::write(&bad_repro, serde_json::to_string_pretty(&art_json).unwrap()).unwrap();
    let bad_rep = Command::new(detwasm_bin())
        .args([
            "replay",
            bad_repro.to_str().unwrap(),
            "--verbose-sink",
            sink.to_str().unwrap(),
        ])
        .output()
        .expect("run replay with mismatched trace_hash");
    assert_ne!(bad_rep.status.code(), Some(10));
    assert_ne!(bad_rep.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&bad_rep.stderr).contains("trace_hash mismatch"),
        "stderr={}",
        String::from_utf8_lossy(&bad_rep.stderr)
    );

    // 3. Legacy artifact (no saved trace_hash) still succeeds via silent control-replay verification.
    art_json.as_object_mut().unwrap().remove("trace_hash");
    let legacy_repro = tmp.join("legacy.detrepro");
    std::fs::write(
        &legacy_repro,
        serde_json::to_string_pretty(&art_json).unwrap(),
    )
    .unwrap();
    let leg_rep = Command::new(detwasm_bin())
        .args([
            "replay",
            legacy_repro.to_str().unwrap(),
            "--verbose-sink",
            sink.to_str().unwrap(),
        ])
        .output()
        .expect("run legacy replay --verbose-sink");
    assert_eq!(
        leg_rep.status.code(),
        Some(10),
        "stderr={}",
        String::from_utf8_lossy(&leg_rep.stderr)
    );
}
