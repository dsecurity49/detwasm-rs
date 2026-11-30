use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

use detwasm_runtime::vfs::{DetVfs, DiskFaultConfig};
use detwasm_runtime::wasi_core::{DetWasiConfig, DET_WALL_EPOCH_SECS};
use detwasm_runtime::wasi_p3::run_wasip3_bytes;
use detwasm_types::Seed64;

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
