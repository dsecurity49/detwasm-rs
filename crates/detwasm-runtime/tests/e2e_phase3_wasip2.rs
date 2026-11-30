#![allow(clippy::disallowed_types)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use detwasm_runtime::sockets::DetSocketHub;
use detwasm_runtime::vfs::{DetVfs, DiskFaultConfig};
use detwasm_runtime::wasi_p2::{
    build_wasip2_engine, run_wasip2_component, DetWasiP2Cluster, DetWasiP2Config,
    DET_WALL_EPOCH_SECS,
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
