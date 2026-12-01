//! Example 2: WAL / SSTable `link_at` + `fsync` power-loss corruption detection.
//!
//! Demonstrates how DetWasm's shared-inode `DetVfs::link_at` and ALICE-style parent-directory
//! `sync_dir` crash model deterministically catch a classic storage-engine durability bug:
//! promoting a WAL segment into an SSTable directory via hard link + unlink without calling
//! `sync_dir` on the destination directory before unlinking the source.
//!
//! Run with:
//! ```bash
//! cargo run --locked -p detwasm-runtime --example wal_sstable_link_crash
//! ```

use detwasm_runtime::vfs::{DetVfs, DiskFaultConfig};
use detwasm_types::{IncarnationId, NodeId, Seed64};

fn run_compaction(sync_sst_dir: bool, seed: u64) -> (bool, String) {
    let mut vfs = DetVfs::new();
    vfs.mkdir("/wal").expect("mkdir /wal");
    vfs.mkdir("/sst").expect("mkdir /sst");
    vfs.sync_dir("/").expect("sync /");
    vfs.sync_dir("/wal").expect("sync /wal");
    vfs.sync_dir("/sst").expect("sync /sst");

    // 1. Write and fsync a WAL segment durably.
    let seg = "/wal/seg-001.sst";
    let payload = b"SSTABLE_V1:key=42,val=9001,crc=0xDEADBEEF";
    vfs.open_file(seg, true, true, false).expect("create seg");
    vfs.write_at(seg, 0, payload).expect("write seg");
    vfs.sync_file(seg).expect("fsync seg");
    vfs.sync_dir("/wal").expect("sync /wal");

    // 2. Promote the segment into /sst via hard link (zero-copy Compaction L0 promotion).
    let dst = "/sst/L0-001.sst";
    vfs.link_at(seg, dst, false).expect("link_at into /sst");
    assert_eq!(vfs.stat(dst).expect("stat dst").nlink, 2);

    if sync_sst_dir {
        // FIX: Persist the new directory entry in /sst BEFORE unlinking /wal/seg-001.sst.
        vfs.sync_dir("/sst").expect("sync /sst");
    }

    // 3. Remove the old WAL link and simulate a sudden power loss right afterward!
    vfs.unlink(seg).expect("unlink old wal seg");
    let mut crash_rng = Seed64(seed).derive_node_rng(NodeId(0), IncarnationId(0));
    let report = vfs.crash_power_loss(&mut crash_rng, &DiskFaultConfig::default());

    let survived = vfs.read_at(dst, 0, 256).ok().as_deref() == Some(payload.as_slice());
    let merkle = vfs.merkle_root().to_hex();
    println!(
        "[sync_sst_dir={sync_sst_dir:<5}] survived={survived:<5} files_dropped={} merkle={}",
        report.files_dropped,
        &merkle[..16]
    );
    (survived, merkle)
}

fn main() {
    // 1. Buggy compaction: omits `sync_dir("/sst")` -> power loss drops the new hard link!
    let (buggy_survived_1, m1) = run_compaction(false, 1337);
    let (buggy_survived_2, m2) = run_compaction(false, 1337);
    assert!(
        !buggy_survived_1,
        "buggy compaction without sync_dir must lose the un-synced hard link on crash"
    );
    assert_eq!(
        (buggy_survived_1, m1),
        (buggy_survived_2, m2),
        "crash corruption must be bit-for-bit deterministic"
    );

    // 2. Fixed compaction: calls `sync_dir("/sst")` before unlinking -> 100% durable!
    let (fixed_survived_1, fm1) = run_compaction(true, 1337);
    let (fixed_survived_2, fm2) = run_compaction(true, 1337);
    assert!(
        fixed_survived_1,
        "fixed compaction with sync_dir must survive power loss intact"
    );
    assert_eq!(
        (fixed_survived_1, fm1),
        (fixed_survived_2, fm2),
        "durable post-crash state must be deterministic"
    );

    println!("PASS: caught un-synced link_at power-loss corruption and verified sync_dir fix!");
}
