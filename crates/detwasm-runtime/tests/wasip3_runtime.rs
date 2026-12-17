use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use detwasm_runtime::sockets::DetSocketHub;
use detwasm_runtime::vfs::{DetVfs, DiskFaultConfig};
use detwasm_runtime::wasi_core::{DET_WALL_EPOCH_SECS, DetWasiConfig};
use detwasm_runtime::wasi_p3::{DetWasiP3Cluster, build_wasip3_engine, run_wasip3_bytes};
use detwasm_types::Seed64;
use detwasm_types::{NodeId, SimTimeNs};
use wasmtime::component::Component;

static WASIP3_GUEST_BYTES: OnceLock<Vec<u8>> = OnceLock::new();

fn compile_wasip3_guest() -> &'static [u8] {
    WASIP3_GUEST_BYTES.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let src = root.join("guests/wasip3_node/src/main.rs");
        let out =
            std::env::temp_dir().join(format!("detwasm_wasip3_node_{}.wasm", std::process::id()));
        let status = Command::new("rustc")
            .args([
                "--edition=2021",
                "--target=wasm32-wasip3",
                "-O",
                src.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .status()
            .expect("invoke rustc for wasm32-wasip3");
        assert!(status.success(), "rustc wasm32-wasip3 compilation failed");
        let bytes = std::fs::read(&out).expect("read compiled wasip3 wasm");
        let _ = std::fs::remove_file(&out);
        bytes
    })
}

#[test]
fn test_wasip3_unmodified_rust_clocks_sleep_rng_vfs_and_crash_determinism() {
    let wasm = compile_wasip3_guest();

    let mut vfs1 = DetVfs::new();
    let cfg1 = DetWasiConfig {
        seed: Seed64(4242),
        ..Default::default()
    };
    let r1 = run_wasip3_bytes(wasm, cfg1, &mut vfs1).expect("run wasip3 #1");

    let mut vfs2 = DetVfs::new();
    let cfg2 = DetWasiConfig {
        seed: Seed64(4242),
        ..Default::default()
    };
    let r2 = run_wasip3_bytes(wasm, cfg2, &mut vfs2).expect("run wasip3 #2");

    let mut vfs3 = DetVfs::new();
    let cfg3 = DetWasiConfig {
        seed: Seed64(9999),
        ..Default::default()
    };
    let r3 = run_wasip3_bytes(wasm, cfg3, &mut vfs3).expect("run wasip3 #3");

    let out1 = String::from_utf8_lossy(&r1.stdout);
    println!("[WASIP3 E2E] {out1}");
    assert_eq!(
        r1.exit_code,
        0,
        "stderr={}",
        String::from_utf8_lossy(&r1.stderr)
    );
    assert!(out1.contains("WASIP3_OK elapsed_ms=250"), "stdout={out1}");
    assert!(
        out1.contains(&format!("wall_secs={DET_WALL_EPOCH_SECS}")),
        "stdout={out1}"
    );
    assert!(out1.contains("file=wasi03-durable-ok"), "stdout={out1}");
    assert!(r1.final_time.as_ms() >= 250);
    assert!(r1.virtual_sleeps >= 1);

    // Same seed => bit-exact identical output, virtual time, and VFS Merkle root.
    assert_eq!(r1.stdout, r2.stdout);
    assert_eq!(r1.final_time, r2.final_time);
    assert_eq!(r1.vfs_merkle_root, r2.vfs_merkle_root);
    // Different seed => different deterministic RandomState hash.
    assert_ne!(r1.stdout, r3.stdout);

    // Power-loss crash on DetVfs: durable.txt survives, un-fsynced volatile.txt is dropped.
    let mut disk_rng = Seed64(4242).derive_disk_rng(detwasm_types::NodeId(0));
    let crash_rep = vfs1.crash_power_loss(&mut disk_rng, &DiskFaultConfig::default());
    assert_eq!(
        vfs1.read_at("/durable.txt", 0, 64)
            .expect("durable survives"),
        b"wasi03-durable-ok"
    );
    assert!(vfs1.read_at("/volatile.txt", 0, 64).is_err());
    assert!(crash_rep.files_dropped >= 1);
}

static WASIP3_TCP_GUEST: OnceLock<Vec<u8>> = OnceLock::new();

fn compile_wasip3_tcp_guest() -> &'static [u8] {
    WASIP3_TCP_GUEST.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap();
        let src = root.join("guests/wasip2_tcp_cluster/src/main.rs");
        let out =
            std::env::temp_dir().join(format!("detwasm_wasip3_tcp_{}.wasm", std::process::id()));
        let status = Command::new("rustc")
            .args([
                "--edition=2021",
                "--target=wasm32-wasip3",
                "-O",
                src.to_str().unwrap(),
                "-o",
                out.to_str().unwrap(),
            ])
            .status()
            .expect("invoke rustc for wasm32-wasip3 tcp guest");
        assert!(
            status.success(),
            "rustc wasm32-wasip3 tcp compilation failed"
        );
        let bytes = std::fs::read(&out).expect("read compiled wasip3 tcp wasm");
        let _ = std::fs::remove_file(&out);
        bytes
    })
}

#[test]
fn test_wasip3_two_node_ipv4_and_ipv6_tcp_cluster_determinism() {
    let wasm = compile_wasip3_tcp_guest();
    let engine = build_wasip3_engine().expect("build wasip3 engine");
    let comp = Component::new(&engine, wasm).expect("compile wasip3 tcp component");

    for (addr, expected_peer) in [("127.0.0.1:8080", "127.0.0.1"), ("[::1]:9100", "::1")] {
        let run_once = || {
            let mut cluster =
                DetWasiP3Cluster::new(engine.clone(), SimTimeNs::ZERO, DetSocketHub::new());
            cluster.add_node(
                DetWasiConfig {
                    seed: Seed64(808),
                    node_id: NodeId(0),
                    args: vec!["tcp.wasm".into(), "server".into(), addr.into()],
                    ..Default::default()
                },
                comp.clone(),
                DetVfs::new(),
            );
            cluster.add_node(
                DetWasiConfig {
                    seed: Seed64(808),
                    node_id: NodeId(1),
                    args: vec!["tcp.wasm".into(), "client".into(), addr.into()],
                    ..Default::default()
                },
                comp.clone(),
                DetVfs::new(),
            );
            cluster.run(4_000).expect("run wasip3 tcp cluster")
        };

        let (o1, _, s1) = run_once();
        let (o2, _, s2) = run_once();

        let srv_out = String::from_utf8_lossy(&o1[0].stdout);
        let cli_out = String::from_utf8_lossy(&o1[1].stdout);
        println!("[WASIP3 CLUSTER {addr}] srv={srv_out:?} cli={cli_out:?}");
        assert!(
            srv_out.contains(&format!(
                "SERVER_RECV=DETWASM-PING peer={expected_peer} elapsed_ms=75"
            )),
            "unexpected server output for {addr}: {srv_out}"
        );
        assert!(
            cli_out.contains("CLIENT_RECV=ECHO:DETWASM-PING elapsed_ms=75"),
            "unexpected client output for {addr}: {cli_out}"
        );
        assert_eq!(o1[0].stdout, o2[0].stdout);
        assert_eq!(o1[1].stdout, o2[1].stdout);
        assert_eq!(s1.merkle_root(), s2.merkle_root());
    }
}

#[test]
fn test_wasip3_differential_conformance_against_native_host_fs() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = root.join("guests/wasip2_fs_conformance/src/main.rs");
    let pid = std::process::id();
    let native_bin = std::env::temp_dir().join(format!(
        "detwasm_p3_fs_native_{pid}{}",
        std::env::consts::EXE_SUFFIX
    ));
    let wasm_bin = std::env::temp_dir().join(format!("detwasm_p3_fs_guest_{pid}.wasm"));
    let native_dir = std::env::temp_dir().join(format!("detwasm_p3_fs_root_{pid}"));
    let _ = std::fs::remove_dir_all(&native_dir);
    std::fs::create_dir_all(&native_dir).expect("create native temp dir");

    assert!(
        Command::new("rustc")
            .args([
                "--edition=2021",
                "-O",
                src.to_str().unwrap(),
                "-o",
                native_bin.to_str().unwrap(),
            ])
            .status()
            .expect("compile native fs conformance")
            .success()
    );
    assert!(
        Command::new("rustc")
            .args([
                "--edition=2021",
                "--target=wasm32-wasip3",
                "-O",
                src.to_str().unwrap(),
                "-o",
                wasm_bin.to_str().unwrap(),
            ])
            .status()
            .expect("compile wasip3 fs conformance")
            .success()
    );

    let native_out = Command::new(&native_bin)
        .arg(&native_dir)
        .output()
        .expect("run native fs conformance");
    assert!(
        native_out.status.success(),
        "native failed: {}",
        String::from_utf8_lossy(&native_out.stderr)
    );

    let wasm_bytes = std::fs::read(&wasm_bin).expect("read wasip3 fs wasm");
    let mut vfs = DetVfs::new();
    let det_res = run_wasip3_bytes(
        &wasm_bytes,
        DetWasiConfig {
            seed: Seed64(1),
            args: vec!["fs_conformance.wasm".into(), "/".into()],
            ..Default::default()
        },
        &mut vfs,
    )
    .expect("run wasip3 fs conformance");

    let _ = std::fs::remove_file(&native_bin);
    let _ = std::fs::remove_file(&wasm_bin);
    let _ = std::fs::remove_dir_all(&native_dir);

    assert_eq!(det_res.exit_code, 0);
    assert_eq!(
        String::from_utf8_lossy(&det_res.stdout),
        String::from_utf8_lossy(&native_out.stdout),
        "WASI 0.3 DetVfs diverged from native host OS filesystem!"
    );
}

#[test]
fn test_wasip3_kv_power_loss_caught_and_verified_via_cluster_harness() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::wasi_core::{WasiClusterFault, WasiVersion};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = root.join("guests/wasip2_kv_service/src/main.rs");
    let out = std::env::temp_dir().join(format!("detwasm_p3_kv_{}.wasm", std::process::id()));
    let status = Command::new("rustc")
        .args([
            "--edition=2021",
            "--target=wasm32-wasip3",
            "-O",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ])
        .status()
        .expect("compile wasip2_kv_service to wasm32-wasip3");
    assert!(
        status.success(),
        "rustc wasm32-wasip3 kv compilation failed"
    );
    let wasm = std::fs::read(&out).expect("read p3 kv wasm");
    let _ = std::fs::remove_file(&out);

    let crash_fault = |server_args: Vec<String>| WasiClusterFault::PowerLossCrash {
        at_ms: 40,
        node: NodeId(0),
        disk_cfg: DiskFaultConfig::default(),
        restart_args: Some(server_args),
    };

    // Buggy (--bug-no-fsync): un-fsynced PUT is lost on power loss at 40ms -> GET returns NONE.
    let buggy_rep = ClusterTestHarness::new(Seed64(123))
        .wasi_version(WasiVersion::P3)
        .tcp_delay_ms(2)
        .node(
            NodeId(0),
            wasm.clone(),
            vec![
                "server".into(),
                "127.0.0.1:9001".into(),
                "--bug-no-fsync".into(),
            ],
        )
        .node(
            NodeId(1),
            wasm.clone(),
            vec!["client".into(), "127.0.0.1:9001".into()],
        )
        .fault(crash_fault(vec![
            "kv.wasm".into(),
            "server".into(),
            "127.0.0.1:9001".into(),
            "--bug-no-fsync".into(),
        ]))
        .assert_deterministic()
        .expect("deterministic buggy p3 kv run");
    let buggy_cli = String::from_utf8_lossy(&buggy_rep.outcomes[1].stdout);
    assert!(
        buggy_cli.contains("OP PUT 1 42 OK") && buggy_cli.contains("OP GET 1 NONE"),
        "expected lost write on buggy WASI 0.3 KV: {buggy_cli}"
    );

    // Fixed (sync_all): durable PUT survives power loss at 40ms -> GET returns VAL 42.
    let fixed_rep = ClusterTestHarness::new(Seed64(123))
        .wasi_version(WasiVersion::P3)
        .tcp_delay_ms(2)
        .node(
            NodeId(0),
            wasm.clone(),
            vec!["server".into(), "127.0.0.1:9001".into()],
        )
        .node(
            NodeId(1),
            wasm,
            vec!["client".into(), "127.0.0.1:9001".into()],
        )
        .fault(crash_fault(vec![
            "kv.wasm".into(),
            "server".into(),
            "127.0.0.1:9001".into(),
        ]))
        .assert_deterministic()
        .expect("deterministic fixed p3 kv run");
    let fixed_cli = String::from_utf8_lossy(&fixed_rep.outcomes[1].stdout);
    assert!(
        fixed_cli.contains("OP PUT 1 42 OK") && fixed_cli.contains("OP GET 1 VAL 42"),
        "expected durable write to survive on fixed WASI 0.3 KV: {fixed_cli}"
    );
}

#[test]
fn test_wasip3_two_node_udp_cluster_ipv4_ipv6_and_link_partition() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::wasi_core::{WasiClusterFault, WasiVersion};

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = root.join("guests/wasip2_udp_cluster/src/main.rs");
    let out = std::env::temp_dir().join(format!("detwasm_p3_udp_{}.wasm", std::process::id()));
    let status = Command::new("rustc")
        .args([
            "--edition=2021",
            "--target=wasm32-wasip3",
            "-O",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ])
        .status()
        .expect("compile wasip2_udp_cluster to wasm32-wasip3");
    assert!(
        status.success(),
        "rustc wasm32-wasip3 udp compilation failed"
    );
    let wasm = std::fs::read(&out).expect("read p3 udp wasm");
    let _ = std::fs::remove_file(&out);

    for (addr, expected_peer) in [("127.0.0.1:8284", "127.0.0.1"), ("[::1]:8285", "::1")] {
        let rep = ClusterTestHarness::new(Seed64(909))
            .wasi_version(WasiVersion::P3)
            .node(NodeId(0), wasm.clone(), vec!["server".into(), addr.into()])
            .node(NodeId(1), wasm.clone(), vec!["client".into(), addr.into()])
            .fault(WasiClusterFault::LinkPartition {
                at_ms: 0,
                src: NodeId(1),
                dst: NodeId(0),
                partitioned: true,
            })
            .fault(WasiClusterFault::LinkPartition {
                at_ms: 25,
                src: NodeId(1),
                dst: NodeId(0),
                partitioned: false,
            })
            .assert_deterministic()
            .expect("deterministic wasip3 udp cluster");

        let srv_out = String::from_utf8_lossy(&rep.outcomes[0].stdout);
        let cli_out = String::from_utf8_lossy(&rep.outcomes[1].stdout);
        assert!(
            srv_out.contains(&format!("UDP_SERVER_OK msg=DGRAM-2 peer={expected_peer}")),
            "unexpected p3 udp server stdout ({addr}): {srv_out}"
        );
        assert!(
            cli_out.contains("UDP_CLIENT_OK reply=UDP_ECHO:DGRAM-2"),
            "unexpected p3 udp client stdout ({addr}): {cli_out}"
        );
    }
}

#[test]
fn test_wasip3_unmodified_tokio_cluster_determinism() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::wasi_core::WasiVersion;

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let manifest = root.join("guests/wasip2_tokio_cluster/Cargo.toml");
    let guest_target_dir = root.join("target/guest_builds/wasip3_tokio_cluster");
    let status = Command::new("cargo")
        .env_remove("CARGO_TARGET_DIR")
        .env("RUSTFLAGS", "--cfg tokio_unstable")
        .args([
            "build",
            "--locked",
            "--manifest-path",
            manifest.to_str().unwrap(),
            "--target",
            "wasm32-wasip3",
            "--target-dir",
            guest_target_dir.to_str().unwrap(),
            "--release",
        ])
        .status()
        .expect("build wasip2_tokio_cluster for wasm32-wasip3");
    assert!(status.success(), "cargo build tokio wasm32-wasip3 failed");

    let wasm_path = guest_target_dir.join("wasm32-wasip3/release/wasip2-tokio-cluster.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("read compiled p3 tokio wasm");

    for (addr, expected_peer) in [("127.0.0.1:8183", "127.0.0.1"), ("[::1]:8184", "::1")] {
        let rep = ClusterTestHarness::new(Seed64(1337))
            .wasi_version(WasiVersion::P3)
            .tcp_delay_ms(2)
            .node(
                NodeId(0),
                wasm_bytes.clone(),
                vec!["server".into(), addr.into()],
            )
            .node(
                NodeId(1),
                wasm_bytes.clone(),
                vec!["client".into(), addr.into()],
            )
            .assert_deterministic()
            .expect("deterministic p3 tokio cluster run");

        let srv_out = String::from_utf8_lossy(&rep.outcomes[0].stdout);
        let cli_out = String::from_utf8_lossy(&rep.outcomes[1].stdout);
        assert!(
            srv_out.contains(&format!(
                "TOKIO_SERVER_OK msg=HELLO-TOKIO-WASI peer={expected_peer}"
            )),
            "unexpected p3 tokio server stdout ({addr}): {srv_out}"
        );
        assert!(
            cli_out.contains("TOKIO_CLIENT_OK reply=TOKIO_ECHO:HELLO-TOKIO-WASI"),
            "unexpected p3 tokio client stdout ({addr}): {cli_out}"
        );
    }
}

#[test]
fn test_wasip3_scheduled_enospc_and_eio_cluster_faults() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::wasi_core::{WasiClusterFault, WasiVersion};

    let wasm = compile_wasip3_guest().to_vec();

    let enospc = ClusterTestHarness::new(Seed64(11))
        .wasi_version(WasiVersion::P3)
        .node(NodeId(0), wasm.clone(), vec![])
        .fault(WasiClusterFault::SetDiskQuota {
            at_ms: 0,
            node: NodeId(0),
            max_bytes: Some(0),
        })
        .run();
    assert!(
        enospc.is_err(),
        "expected ENOSPC fault to fail wasip3 write"
    );

    let eio = ClusterTestHarness::new(Seed64(11))
        .wasi_version(WasiVersion::P3)
        .node(NodeId(0), wasm, vec![])
        .fault(WasiClusterFault::InjectNextSyncEio {
            at_ms: 0,
            node: NodeId(0),
        })
        .run();
    assert!(eio.is_err(), "expected EIO fault to fail wasip3 sync_all");
}
