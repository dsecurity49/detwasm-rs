#![allow(clippy::disallowed_methods)]
#![allow(clippy::disallowed_types)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use detwasm_runtime::sockets::DetSocketHub;
use detwasm_runtime::vfs::{DetVfs, DiskFaultConfig};
use detwasm_runtime::wasi_p2::{
    DET_WALL_EPOCH_SECS, DetWasiP2Cluster, DetWasiP2Config, WasiClusterFault, build_wasip2_engine,
    run_wasip2_component,
};
use detwasm_types::{NodeId, Seed64, SimTimeNs};
use wasmtime::component::Component;

fn compile_wasip2_guest() -> &'static [u8] {
    static GUEST_BYTES: OnceLock<Vec<u8>> = OnceLock::new();
    GUEST_BYTES.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
        let src = workspace_root.join("guests/wasip2_wal_node/src/main.rs");
        let out = std::env::temp_dir().join(format!(
            "detwasm_wasip2_wal_node_{}.wasm",
            std::process::id()
        ));

        let status = Command::new("rustc")
            .arg("--edition=2021")
            .arg("--target=wasm32-wasip2")
            .arg("-O")
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status()
            .expect("invoke rustc --target=wasm32-wasip2");
        assert!(
            status.success(),
            "failed to compile unmodified Rust wasm32-wasip2 guest"
        );
        let bytes = std::fs::read(&out).expect("read compiled wasm32-wasip2 component");
        let _ = std::fs::remove_file(&out);
        bytes
    })
}

#[test]
fn test_wasip2_unmodified_rust_clocks_sleep_rng_determinism() {
    let wasm_bytes = compile_wasip2_guest();
    let engine = build_wasip2_engine().expect("build engine");
    let component = Component::new(&engine, wasm_bytes).expect("compile component");

    let t0 = Instant::now();
    let mut vfs1 = DetVfs::new();
    let mut socks1 = DetSocketHub::new();
    let out1 = run_wasip2_component(
        &engine,
        &component,
        DetWasiP2Config {
            seed: Seed64(777),
            args: vec!["wasip2_wal_node.wasm".into(), "write".into()],
            ..Default::default()
        },
        &mut vfs1,
        &mut socks1,
    )
    .expect("run 1");
    let real_elapsed = t0.elapsed();

    // Sleep real host wall-clock time to prove zero host clock leakage.
    std::thread::sleep(Duration::from_millis(30));

    let mut vfs2 = DetVfs::new();
    let mut socks2 = DetSocketHub::new();
    let out2 = run_wasip2_component(
        &engine,
        &component,
        DetWasiP2Config {
            seed: Seed64(777),
            args: vec!["wasip2_wal_node.wasm".into(), "write".into()],
            ..Default::default()
        },
        &mut vfs2,
        &mut socks2,
    )
    .expect("run 2");

    // Different seed must produce different RNG hash.
    let mut vfs3 = DetVfs::new();
    let mut socks3 = DetSocketHub::new();
    let out3 = run_wasip2_component(
        &engine,
        &component,
        DetWasiP2Config {
            seed: Seed64(778),
            args: vec!["wasip2_wal_node.wasm".into(), "write".into()],
            ..Default::default()
        },
        &mut vfs3,
        &mut socks3,
    )
    .expect("run 3");

    let s1 = String::from_utf8_lossy(&out1.stdout);
    let s3 = String::from_utf8_lossy(&out3.stdout);
    println!(
        "[WASIP2 TEST 1] real_elapsed={:.2}ms | virtual_final={}ms | sleeps={} | fuel={} | stdout={}",
        real_elapsed.as_secs_f64() * 1000.0,
        out1.final_time.as_ms(),
        out1.virtual_sleeps,
        out1.fuel_consumed,
        s1.trim()
    );

    assert_eq!(out1.exit_code, 0);
    assert_eq!(out1.stdout, out2.stdout);
    assert_eq!(out1.final_time, SimTimeNs::from_ms(250));
    assert_eq!(out2.final_time, SimTimeNs::from_ms(250));
    assert_eq!(out1.vfs_merkle_root, out2.vfs_merkle_root);
    assert!(out1.virtual_sleeps >= 1);
    assert!(s1.contains(&format!("wall_before={}", DET_WALL_EPOCH_SECS * 1000)));
    assert!(s1.contains("elapsed_ms=250"));
    assert_ne!(s1, s3, "different seed must produce different RNG output");
}

#[test]
fn test_wasip2_crash_recovery_fsync_vs_unfsynced_torn_writes() {
    let wasm_bytes = compile_wasip2_guest();
    let engine = build_wasip2_engine().expect("build engine");
    let component = Component::new(&engine, wasm_bytes).expect("compile component");

    // Run twice with identical seed to prove torn-write crash recovery is bit-exact.
    let run_crash_cycle = || {
        let mut vfs = DetVfs::new();
        let mut socks = DetSocketHub::new();

        let w = run_wasip2_component(
            &engine,
            &component,
            DetWasiP2Config {
                seed: Seed64(42),
                node_id: NodeId(0),
                incarnation: 0,
                args: vec!["wasip2_wal_node.wasm".into(), "write".into()],
                ..Default::default()
            },
            &mut vfs,
            &mut socks,
        )
        .expect("write phase");
        assert_eq!(w.exit_code, 0);

        let pre_crash_snap = vfs.snapshot();
        let mut disk_rng = Seed64(42).derive_disk_rng(NodeId(0));
        let crash_rep = vfs.crash_power_loss(&mut disk_rng, &DiskFaultConfig::default());

        let r = run_wasip2_component(
            &engine,
            &component,
            DetWasiP2Config {
                seed: Seed64(42),
                node_id: NodeId(0),
                incarnation: 1,
                start_time: w.final_time,
                args: vec!["wasip2_wal_node.wasm".into(), "recover".into()],
                ..Default::default()
            },
            &mut vfs,
            &mut socks,
        )
        .expect("recover phase");
        assert_eq!(r.exit_code, 0);

        // Verify snapshot restore recovers all 3072 pre-crash bytes cleanly.
        vfs.restore(&pre_crash_snap);
        assert_eq!(vfs.stat("/wal.dat").unwrap().size, 3072);

        (crash_rep, r)
    };

    let (rep1, rec1) = run_crash_cycle();
    let (rep2, rec2) = run_crash_cycle();
    let out1 = String::from_utf8_lossy(&rec1.stdout);
    println!(
        "[WASIP2 TEST 2] crash={rep1:?} | recover_stdout={}",
        out1.trim()
    );

    assert_eq!(rep1, rep2);
    assert_eq!(rec1.stdout, rec2.stdout);
    assert_eq!(rec1.vfs_merkle_root, rec2.vfs_merkle_root);
    assert!(
        out1.contains("rec_a_intact=true"),
        "fsynced record A must survive crash"
    );
    assert!(
        out1.contains("rec_b_full=false"),
        "un-fsynced record B must not survive intact after power-loss torn write"
    );
}

#[test]
fn test_wasip2_partial_512b_torn_write_reproducibility() {
    let wasm_bytes = compile_wasip2_guest();
    let engine = build_wasip2_engine().expect("build engine");
    let component = Component::new(&engine, wasm_bytes).expect("compile component");

    // Find a seed that produces a genuine partial torn write (both persisted and lost sectors).
    let mut torn_seed = None;
    for candidate in 1..=64u64 {
        let mut rng = Seed64(candidate).derive_disk_rng(NodeId(0));
        let mut persisted = 0usize;
        let mut lost = 0usize;
        for _ in 0..4 {
            if rng.chance_ppm(500_000) {
                persisted += 1;
            } else {
                lost += 1;
            }
        }
        if persisted > 0 && lost > 0 {
            torn_seed = Some(Seed64(candidate));
            break;
        }
    }
    let seed = torn_seed.expect("must find partial torn-write seed");

    let run_once = || {
        let mut vfs = DetVfs::new();
        let mut socks = DetSocketHub::new();
        let w = run_wasip2_component(
            &engine,
            &component,
            DetWasiP2Config {
                seed,
                node_id: NodeId(0),
                incarnation: 0,
                args: vec!["wasip2_wal_node.wasm".into(), "write".into()],
                ..Default::default()
            },
            &mut vfs,
            &mut socks,
        )
        .expect("write");
        let mut disk_rng = seed.derive_disk_rng(NodeId(0));
        let rep = vfs.crash_power_loss(&mut disk_rng, &DiskFaultConfig::default());
        let r = run_wasip2_component(
            &engine,
            &component,
            DetWasiP2Config {
                seed,
                node_id: NodeId(0),
                incarnation: 1,
                start_time: w.final_time,
                args: vec!["wasip2_wal_node.wasm".into(), "recover".into()],
                ..Default::default()
            },
            &mut vfs,
            &mut socks,
        )
        .expect("recover");
        (rep, r)
    };

    let (rep1, rec1) = run_once();
    let (rep2, rec2) = run_once();
    let out1 = String::from_utf8_lossy(&rec1.stdout);
    println!(
        "[WASIP2 TEST 3] seed={} | crash={rep1:?} | recover_stdout={}",
        seed.0,
        out1.trim()
    );

    assert!(rep1.torn_sectors_persisted > 0 && rep1.dirty_sectors_lost > 0);
    assert_eq!(rep1, rep2);
    assert_eq!(rec1.stdout, rec2.stdout);
    assert_eq!(rec1.vfs_merkle_root, rec2.vfs_merkle_root);
    assert!(out1.contains("rec_a_intact=true"));
    assert!(out1.contains("rec_b_full=false"));
    assert!(
        !out1.contains("rec_b_bytes=0"),
        "partial torn write must persist at least one 512B sector of B"
    );
}

fn compile_wasip2_tcp_guest() -> &'static [u8] {
    static TCP_GUEST: OnceLock<Vec<u8>> = OnceLock::new();
    TCP_GUEST.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
        let src = workspace_root.join("guests/wasip2_tcp_cluster/src/main.rs");
        let out = std::env::temp_dir().join(format!(
            "detwasm_wasip2_tcp_cluster_{}.wasm",
            std::process::id()
        ));

        let status = Command::new("rustc")
            .arg("--edition=2021")
            .arg("--target=wasm32-wasip2")
            .arg("-O")
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status()
            .expect("invoke rustc --target=wasm32-wasip2 for tcp guest");
        assert!(status.success(), "failed to compile wasip2_tcp_cluster");
        let bytes = std::fs::read(&out).expect("read compiled tcp component");
        let _ = std::fs::remove_file(&out);
        bytes
    })
}

#[test]
fn test_wasip2_two_node_std_net_tcp_cluster_determinism() {
    let wasm_bytes = compile_wasip2_tcp_guest();
    let engine = build_wasip2_engine().expect("build engine");
    let component = Component::new(&engine, wasm_bytes).expect("compile component");

    let run_cluster = || {
        let t0 = Instant::now();
        let mut cluster = DetWasiP2Cluster::new(engine.clone(), SimTimeNs(0), DetSocketHub::new());
        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(99),
                node_id: NodeId(0),
                args: vec!["tcp.wasm".into(), "server".into()],
                ..Default::default()
            },
            component.clone(),
            DetVfs::new(),
        );
        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(99),
                node_id: NodeId(1),
                args: vec!["tcp.wasm".into(), "client".into()],
                ..Default::default()
            },
            component.clone(),
            DetVfs::new(),
        );
        let (outcomes, _, _) = cluster.run(1000).expect("run 2-node wasip2 tcp cluster");
        (outcomes, t0.elapsed())
    };

    let (r1, dt1) = run_cluster();
    let (r2, _dt2) = run_cluster();

    let srv_out = String::from_utf8_lossy(&r1[0].stdout);
    let cli_out = String::from_utf8_lossy(&r1[1].stdout);
    println!(
        "[WASIP2 TEST 4] 2-node std::net TCP cluster in {:.2}ms real | virtual_final={}ms | server=`{}` | client=`{}`",
        dt1.as_secs_f64() * 1000.0,
        r1[1].final_time.as_ms(),
        srv_out.trim(),
        cli_out.trim()
    );

    assert_eq!(r1[0].exit_code, 0);
    assert_eq!(r1[1].exit_code, 0);
    assert!(srv_out.contains("SERVER_RECV=DETWASM-PING"));
    assert!(cli_out.contains("CLIENT_RECV=ECHO:DETWASM-PING"));
    assert_eq!(r1[0].final_time, SimTimeNs::from_ms(75));
    assert_eq!(r1[1].final_time, SimTimeNs::from_ms(75));
    // Bit-for-bit identical across runs!
    assert_eq!(r1[0].stdout, r2[0].stdout);
    assert_eq!(r1[1].stdout, r2[1].stdout);
    assert_eq!(r1[0].sockets_merkle_root, r2[0].sockets_merkle_root);
}

fn compile_wasip2_kv_guest() -> &'static [u8] {
    static KV_GUEST: OnceLock<Vec<u8>> = OnceLock::new();
    KV_GUEST.get_or_init(|| {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
        let src = workspace_root.join("guests/wasip2_kv_service/src/main.rs");
        let out = std::env::temp_dir().join(format!(
            "detwasm_wasip2_kv_service_{}.wasm",
            std::process::id()
        ));

        let status = Command::new("rustc")
            .arg("--edition=2021")
            .arg("--target=wasm32-wasip2")
            .arg("-O")
            .arg(&src)
            .arg("-o")
            .arg(&out)
            .status()
            .expect("invoke rustc --target=wasm32-wasip2 for kv guest");
        assert!(status.success(), "failed to compile wasip2_kv_service");
        let bytes = std::fs::read(&out).expect("read compiled kv component");
        let _ = std::fs::remove_file(&out);
        bytes
    })
}

#[test]
fn test_wasip2_kv_service_power_loss_caught_by_porcupine_linearizability_oracle() {
    use detwasm_verify::oracle::{
        HistoryOp, KvInput, KvOutput, KvRegisterModel, LinearizabilityOracle, LinearizabilityResult,
    };

    let wasm_bytes = compile_wasip2_kv_guest();
    let engine = build_wasip2_engine().expect("build engine");
    let component = Component::new(&engine, wasm_bytes).expect("compile component");

    let run_scenario = |bug_no_fsync: bool| -> (LinearizabilityResult, String) {
        let mut cluster = DetWasiP2Cluster::new(engine.clone(), SimTimeNs(0), DetSocketHub::new());
        let mut server_args = vec!["kv.wasm".into(), "server".into()];
        if bug_no_fsync {
            server_args.push("--bug-no-fsync".into());
        }
        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(123),
                node_id: NodeId(0),
                args: server_args.clone(),
                ..Default::default()
            },
            component.clone(),
            DetVfs::new(),
        );
        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(123),
                node_id: NodeId(1),
                args: vec!["kv.wasm".into(), "client".into()],
                ..Default::default()
            },
            component.clone(),
            DetVfs::new(),
        );

        // Inject a real full-Store power-loss crash + clean restart on Node 0 at t=40ms!
        cluster.schedule_fault(WasiClusterFault::PowerLossCrash {
            at_ms: 40,
            node: NodeId(0),
            disk_cfg: DiskFaultConfig {
                torn_write_prob_ppm: 0,
                drop_unfsynced_creates: true,
                require_parent_dir_sync: false,
                ..Default::default()
            },
            restart_args: Some(server_args),
        });

        let (outcomes, _, _) = cluster.run(5_000).expect("run wasip2 kv cluster");
        assert_eq!(outcomes[0].exit_code, 0);
        assert_eq!(outcomes[1].exit_code, 0);

        let client_out = String::from_utf8_lossy(&outcomes[1].stdout).to_string();
        let mut history = Vec::new();
        for (op_id, line) in client_out.lines().enumerate() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["OP", "PUT", k_s, v_s, "OK", inv_s, ret_s] => {
                    history.push(HistoryOp {
                        id: op_id,
                        client: 1,
                        invoke_ns: SimTimeNs::from_ms(inv_s.parse().unwrap()),
                        return_ns: Some(SimTimeNs::from_ms(ret_s.parse().unwrap())),
                        input: KvInput::Put {
                            key: k_s.parse().unwrap(),
                            val: v_s.parse().unwrap(),
                        },
                        output: Some(KvOutput::Ack),
                    });
                }
                ["OP", "GET", k_s, "VAL", v_s, inv_s, ret_s] => {
                    history.push(HistoryOp {
                        id: op_id,
                        client: 1,
                        invoke_ns: SimTimeNs::from_ms(inv_s.parse().unwrap()),
                        return_ns: Some(SimTimeNs::from_ms(ret_s.parse().unwrap())),
                        input: KvInput::Get {
                            key: k_s.parse().unwrap(),
                        },
                        output: Some(KvOutput::Value(Some(v_s.parse().unwrap()))),
                    });
                }
                ["OP", "GET", k_s, "NONE", inv_s, ret_s] => {
                    history.push(HistoryOp {
                        id: op_id,
                        client: 1,
                        invoke_ns: SimTimeNs::from_ms(inv_s.parse().unwrap()),
                        return_ns: Some(SimTimeNs::from_ms(ret_s.parse().unwrap())),
                        input: KvInput::Get {
                            key: k_s.parse().unwrap(),
                        },
                        output: Some(KvOutput::Value(None)),
                    });
                }
                _ => {}
            }
        }
        assert_eq!(
            history.len(),
            2,
            "expected PUT + GET history, got stdout: {client_out}"
        );
        let res = LinearizabilityOracle::check(&KvRegisterModel, &history, 10_000);
        (res, client_out)
    };

    // 1. Missing sync_all() -> power loss drops acknowledged write -> Porcupine catches NonLinearizable!
    let (bug_res, bug_out) = run_scenario(true);
    println!(
        "[WASIP2 TEST 5 - BUGGY]  {bug_res:?} | client_out={}",
        bug_out.trim().replace('\n', " ; ")
    );
    assert!(matches!(
        bug_res,
        LinearizabilityResult::NonLinearizable { .. }
    ));

    // 2. Proper sync_all() -> acknowledged write survives power-loss restart -> Porcupine verifies Linearizable!
    let (ok_res, ok_out) = run_scenario(false);
    println!(
        "[WASIP2 TEST 5 - FIXED]  {ok_res:?} | client_out={}",
        ok_out.trim().replace('\n', " ; ")
    );
    assert!(matches!(ok_res, LinearizabilityResult::Linearizable { .. }));
}

#[test]
fn test_wasip2_differential_conformance_against_native_host_fs() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir.parent().unwrap().parent().unwrap();
    let src = workspace_root.join("guests/wasip2_fs_conformance/src/main.rs");
    let pid = std::process::id();
    let tmp = std::env::temp_dir();

    // 1. Compile and execute natively against the real host OS filesystem.
    let native_bin = tmp.join(format!(
        "detwasm_fs_conf_native_{pid}{}",
        std::env::consts::EXE_SUFFIX
    ));
    let native_root = tmp.join(format!("detwasm_fs_conf_root_{pid}"));
    let _ = std::fs::remove_dir_all(&native_root);
    std::fs::create_dir_all(&native_root).expect("create native temp root");

    let st_native = Command::new("rustc")
        .arg("--edition=2021")
        .arg("-O")
        .arg(&src)
        .arg("-o")
        .arg(&native_bin)
        .status()
        .expect("compile native conformance binary");
    assert!(st_native.success());

    let native_out = Command::new(&native_bin)
        .arg(&native_root)
        .output()
        .expect("run native conformance binary");
    assert!(
        native_out.status.success(),
        "native stderr: {}",
        String::from_utf8_lossy(&native_out.stderr)
    );
    let _ = std::fs::remove_file(&native_bin);
    let _ = std::fs::remove_dir_all(&native_root);

    // 2. Compile the EXACT SAME source to wasm32-wasip2 and run inside DetWasiP2Host (faults off).
    let wasm_out_path = tmp.join(format!("detwasm_fs_conf_{pid}.wasm"));
    let st_wasm = Command::new("rustc")
        .arg("--edition=2021")
        .arg("--target=wasm32-wasip2")
        .arg("-O")
        .arg(&src)
        .arg("-o")
        .arg(&wasm_out_path)
        .status()
        .expect("compile wasm32-wasip2 conformance binary");
    assert!(st_wasm.success());
    let wasm_bytes = std::fs::read(&wasm_out_path).expect("read wasm");
    let _ = std::fs::remove_file(&wasm_out_path);

    let engine = build_wasip2_engine().expect("build engine");
    let component = Component::new(&engine, wasm_bytes).expect("compile component");
    let mut vfs = DetVfs::new();
    let mut socks = DetSocketHub::new();
    let det_out = run_wasip2_component(
        &engine,
        &component,
        DetWasiP2Config {
            seed: Seed64(1),
            args: vec!["fs_conf.wasm".into(), "/".into()],
            ..Default::default()
        },
        &mut vfs,
        &mut socks,
    )
    .expect("run detwasm fs conformance");

    let native_stdout = String::from_utf8_lossy(&native_out.stdout);
    let det_stdout = String::from_utf8_lossy(&det_out.stdout);
    println!(
        "[WASIP2 TEST 6 - DIFFERENTIAL CONFORMANCE] native == detwasm: {}",
        det_stdout.trim().replace('\n', " | ")
    );
    assert_eq!(det_out.exit_code, 0);
    assert_eq!(
        det_stdout, native_stdout,
        "DetWasiP2Host (faults disabled) MUST match native host OS filesystem semantics identically"
    );
}

#[test]
fn test_wasip2_two_node_ipv6_tcp_cluster_determinism() {
    let wasm_bytes = compile_wasip2_tcp_guest();
    let engine = build_wasip2_engine().expect("build engine");
    let comp = Component::new(&engine, wasm_bytes).expect("compile component");

    let run_once = || {
        let mut cluster =
            DetWasiP2Cluster::new(engine.clone(), SimTimeNs::ZERO, DetSocketHub::new());
        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(777),
                node_id: NodeId(0),
                args: vec![
                    "tcp_cluster.wasm".into(),
                    "server".into(),
                    "[::1]:9100".into(),
                ],
                ..Default::default()
            },
            comp.clone(),
            DetVfs::new(),
        );
        cluster.add_node(
            DetWasiP2Config {
                seed: Seed64(777),
                node_id: NodeId(1),
                args: vec![
                    "tcp_cluster.wasm".into(),
                    "client".into(),
                    "[::1]:9100".into(),
                ],
                ..Default::default()
            },
            comp.clone(),
            DetVfs::new(),
        );
        cluster.run(2_000).expect("run IPv6 cluster")
    };

    let (o1, _, s1) = run_once();
    let (o2, _, s2) = run_once();

    let srv_out = String::from_utf8_lossy(&o1[0].stdout);
    let cli_out = String::from_utf8_lossy(&o1[1].stdout);
    assert!(
        srv_out.contains("SERVER_RECV=DETWASM-PING peer=::1 elapsed_ms=75"),
        "unexpected IPv6 server output: {srv_out}"
    );
    assert!(
        cli_out.contains("CLIENT_RECV=ECHO:DETWASM-PING elapsed_ms=75"),
        "unexpected IPv6 client output: {cli_out}"
    );
    assert_eq!(o1[0].stdout, o2[0].stdout);
    assert_eq!(o1[1].stdout, o2[1].stdout);
    assert_eq!(s1.merkle_root(), s2.merkle_root());
}

#[test]
fn test_cluster_test_harness_determinism_and_multi_seed_api() {
    use detwasm_runtime::harness::ClusterTestHarness;

    let wasm_bytes = compile_wasip2_tcp_guest().to_vec();
    let harness = ClusterTestHarness::new(Seed64(500))
        .tcp_delay_ms(2)
        .node(
            NodeId(0),
            wasm_bytes.clone(),
            vec!["server".into(), "127.0.0.1:9200".into()],
        )
        .node(
            NodeId(1),
            wasm_bytes,
            vec!["client".into(), "127.0.0.1:9200".into()],
        );

    let rep = harness
        .assert_deterministic()
        .expect("deterministic harness run");
    assert_eq!(rep.outcomes.len(), 2);
    assert!(
        String::from_utf8_lossy(&rep.outcomes[1].stdout).contains("CLIENT_RECV=ECHO:DETWASM-PING")
    );

    harness
        .run_seeds(3, |_seed, r| {
            let cli_out = String::from_utf8_lossy(&r.outcomes[1].stdout);
            if cli_out.contains("CLIENT_RECV=ECHO:DETWASM-PING") {
                Ok(())
            } else {
                Err(format!("unexpected client stdout: {cli_out}"))
            }
        })
        .expect("all 3 seeds pass");
}

#[test]
fn test_wasip2_unmodified_tokio_cluster_determinism() {
    use detwasm_runtime::harness::ClusterTestHarness;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let manifest = root.join("guests/wasip2_tokio_cluster/Cargo.toml");
    let guest_target_dir = root.join("target/guest_builds/wasip2_tokio_cluster");
    let status = Command::new("cargo")
        .env_remove("CARGO_TARGET_DIR")
        .env("RUSTFLAGS", "--cfg tokio_unstable")
        .args([
            "build",
            "--locked",
            "--manifest-path",
            manifest.to_str().unwrap(),
            "--target",
            "wasm32-wasip2",
            "--target-dir",
            guest_target_dir.to_str().unwrap(),
            "--release",
        ])
        .status()
        .expect("build wasip2_tokio_cluster");
    assert!(status.success(), "cargo build wasip2_tokio_cluster failed");

    let wasm_path = guest_target_dir.join("wasm32-wasip2/release/wasip2-tokio-cluster.wasm");
    let wasm_bytes = std::fs::read(&wasm_path).expect("read compiled tokio wasm");

    for (addr, expected_peer) in [("127.0.0.1:8181", "127.0.0.1"), ("[::1]:8182", "::1")] {
        let rep = ClusterTestHarness::new(Seed64(1337))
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
            .expect("deterministic tokio cluster run");

        let srv_out = String::from_utf8_lossy(&rep.outcomes[0].stdout);
        let cli_out = String::from_utf8_lossy(&rep.outcomes[1].stdout);
        assert!(
            srv_out.contains(&format!(
                "TOKIO_SERVER_OK msg=HELLO-TOKIO-WASI peer={expected_peer} elapsed_ms=66"
            )),
            "unexpected tokio server stdout ({addr}): {srv_out}"
        );
        assert!(
            cli_out.contains("TOKIO_CLIENT_OK reply=TOKIO_ECHO:HELLO-TOKIO-WASI elapsed_ms=68"),
            "unexpected tokio client stdout ({addr}): {cli_out}"
        );
    }
}

#[test]
fn test_wasip2_two_node_udp_cluster_ipv4_ipv6_and_link_partition() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::wasi_core::WasiClusterFault;

    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let src = root.join("guests/wasip2_udp_cluster/src/main.rs");
    let out = std::env::temp_dir().join(format!("detwasm_p2_udp_{}.wasm", std::process::id()));
    let status = Command::new("rustc")
        .args([
            "--edition=2021",
            "--target=wasm32-wasip2",
            "-O",
            src.to_str().unwrap(),
            "-o",
            out.to_str().unwrap(),
        ])
        .status()
        .expect("compile wasip2_udp_cluster");
    assert!(
        status.success(),
        "rustc wasm32-wasip2 udp compilation failed"
    );
    let wasm = std::fs::read(&out).expect("read p2 udp wasm");
    let _ = std::fs::remove_file(&out);

    for (addr, expected_peer) in [("127.0.0.1:8282", "127.0.0.1"), ("[::1]:8283", "::1")] {
        // Partition client -> server at t=0ms (drops DGRAM-1 at t=10ms), heal at t=25ms
        // so DGRAM-2 at t=40ms succeeds deterministically.
        let rep = ClusterTestHarness::new(Seed64(909))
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
            .expect("deterministic wasip2 udp cluster");

        let srv_out = String::from_utf8_lossy(&rep.outcomes[0].stdout);
        let cli_out = String::from_utf8_lossy(&rep.outcomes[1].stdout);
        assert!(
            srv_out.contains(&format!("UDP_SERVER_OK msg=DGRAM-2 peer={expected_peer}")),
            "unexpected p2 udp server stdout ({addr}): {srv_out}"
        );
        assert!(
            cli_out.contains("UDP_CLIENT_OK reply=UDP_ECHO:DGRAM-2"),
            "unexpected p2 udp client stdout ({addr}): {cli_out}"
        );
    }
}

#[test]
fn test_wasip2_scheduled_enospc_and_eio_cluster_faults() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::wasi_core::WasiClusterFault;

    let wasm = compile_wasip2_guest().to_vec();

    // SetDiskQuota(0) causes the WAL write to fail with ENOSPC (guest panics/traps).
    let enospc = ClusterTestHarness::new(Seed64(11))
        .node(NodeId(0), wasm.clone(), vec!["write".into()])
        .fault(WasiClusterFault::SetDiskQuota {
            at_ms: 0,
            node: NodeId(0),
            max_bytes: Some(0),
        })
        .run();
    assert!(enospc.is_err(), "expected ENOSPC fault to fail WAL write");

    // InjectNextSyncEio causes sync_all() to return EIO (guest panics/traps).
    let eio = ClusterTestHarness::new(Seed64(11))
        .node(NodeId(0), wasm.clone(), vec!["write".into()])
        .fault(WasiClusterFault::InjectNextSyncEio {
            at_ms: 0,
            node: NodeId(0),
        })
        .run();
    assert!(eio.is_err(), "expected EIO fault to fail sync_all");
}

#[test]
fn test_wasip2_harness_disk_latency_and_disk_faults() {
    use detwasm_runtime::harness::ClusterTestHarness;
    use detwasm_runtime::vfs::{DiskFaultConfig, DiskLatencyModel};

    let wasm = compile_wasip2_guest().to_vec();

    let baseline = ClusterTestHarness::new(Seed64(19))
        .node(NodeId(0), wasm.clone(), vec!["write".into()])
        .run()
        .expect("baseline write");

    let with_latency = ClusterTestHarness::new(Seed64(19))
        .disk_latency(DiskLatencyModel {
            base_read_ns: 0,
            base_write_ns: 2_000_000,
            base_sync_ns: 5_000_000,
            slow_prob_ppm: 0,
            slow_multiplier: 1,
        })
        .node(NodeId(0), wasm.clone(), vec!["write".into()])
        .assert_deterministic()
        .expect("write with disk latency");
    assert!(
        with_latency.outcomes[0].final_time.0 >= baseline.outcomes[0].final_time.0 + 5_000_000,
        "expected disk_latency to advance virtual clock: base={} latency={}",
        baseline.outcomes[0].final_time.0,
        with_latency.outcomes[0].final_time.0
    );

    let with_fsync_eio = ClusterTestHarness::new(Seed64(19))
        .disk_faults(DiskFaultConfig {
            fsync_eio_prob_ppm: 1_000_000,
            ..DiskFaultConfig::default()
        })
        .node(NodeId(0), wasm, vec!["write".into()])
        .run();
    assert!(
        with_fsync_eio.is_err(),
        "expected disk_faults(fsync_eio_prob_ppm=1_000_000) to fail sync_all"
    );
}
