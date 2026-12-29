//! Landmark v0.3.0 Showcase: Pathfinder Offline Crash Enumeration, Double-Crash
//! (`crash-during-recovery`), Fail-Slow `DiskLatencyModel`, and Protocol-Honest TCP/UDP Chaos.
//!
//! Demonstrates a classic storage-engine bug that passes single-crash testing but loses
//! committed data on a **second crash during recovery**:
//! - Buggy recovery writes `/checkpoint.dat` and immediately unlinks `/wal.log` without
//!   fsyncing `/checkpoint.dat` and `/` first. On a single crash it recovers cleanly, but
//!   Pathfinder's second-pass `enumerate_crash_images` crashes mid-recovery and drops both
//!   the unfsynced checkpoint and the WAL.
//! - Fixed recovery writes `/checkpoint.tmp` -> `sync_file` -> `rename` -> `sync_dir("/")`
//!   before unlinking `/wal.log`, surviving every single-crash and double-crash cut.
//! - Also verifies protocol-honest TCP short-read framing (`max_read_chunk_bytes = Some(3)`)
//!   and fail-slow `DiskLatencyModel` tail spikes.

use detwasm_runtime::sockets::{
    DetSocketHub, SocketErr, TcpPathologyConfig, UdpPathologyConfig, VirtAddr,
};
use detwasm_runtime::vfs::{DetVfs, DiskLatencyModel, DiskOpKind};
use detwasm_types::{NodeId, Seed64, SimTimeNs};

const COMMITTED_RECORD: &[u8] = b"TXN=0001:TRANSFER:ALICE->BOB:500\n";

fn setup_wal_before_crash() -> DetVfs {
    let mut vfs = DetVfs::new();
    vfs.enable_persistence_log(true);
    vfs.open_file("/wal.log", true, false, true).unwrap();
    vfs.write_at("/wal.log", 0, COMMITTED_RECORD).unwrap();
    vfs.sync_file("/wal.log").unwrap();
    vfs.sync_dir("/").unwrap();

    // Uncommitted tail write (spans multiple 512-byte sectors) in volatile page cache.
    let uncommitted = vec![b'U'; 1536];
    vfs.write_at("/wal.log", 512, &uncommitted).unwrap();
    vfs
}

fn recover_buggy(vfs: &mut DetVfs) {
    let wal = vfs.read_at("/wal.log", 0, 4096).unwrap_or_default();
    if wal.starts_with(COMMITTED_RECORD) {
        vfs.open_file("/checkpoint.dat", true, true, true).unwrap();
        vfs.write_at("/checkpoint.dat", 0, COMMITTED_RECORD)
            .unwrap();
        // BUG: unlinks WAL and syncs directory *before* fsyncing /checkpoint.dat!
        let _ = vfs.unlink("/wal.log");
        let _ = vfs.sync_dir("/");
    }
}

fn recover_fixed(vfs: &mut DetVfs) {
    let wal = vfs.read_at("/wal.log", 0, 4096).unwrap_or_default();
    if wal.starts_with(COMMITTED_RECORD) {
        vfs.open_file("/checkpoint.tmp", true, true, true).unwrap();
        vfs.write_at("/checkpoint.tmp", 0, COMMITTED_RECORD)
            .unwrap();
        vfs.sync_file("/checkpoint.tmp").unwrap();
        vfs.rename("/checkpoint.tmp", "/checkpoint.dat").unwrap();
        vfs.sync_file("/checkpoint.dat").unwrap();
        vfs.sync_dir("/").unwrap();
        let _ = vfs.unlink("/wal.log");
        vfs.sync_dir("/").unwrap();
    }
}

fn has_committed_record(vfs: &DetVfs) -> bool {
    let cp = vfs.read_at("/checkpoint.dat", 0, 4096).unwrap_or_default();
    let wal = vfs.read_at("/wal.log", 0, 4096).unwrap_or_default();
    cp.starts_with(COMMITTED_RECORD) || wal.starts_with(COMMITTED_RECORD)
}

fn main() {
    let vfs = setup_wal_before_crash();
    let cuts = vfs.enumerate_crash_images(8, Seed64(42));
    println!(
        "1. Pathfinder Crash #1: enumerated {} unique crash images (persistence ops={})",
        cuts.len(),
        vfs.persistence_log().len()
    );
    assert!(cuts.len() >= 3);

    // Every single-crash image retains the committed WAL prefix.
    for cut in &cuts {
        assert!(
            has_committed_record(&cut.vfs),
            "crash #1 cut {} unexpectedly lost synced WAL",
            cut.label
        );
    }

    // 2. Double-Crash (crash-during-recovery): catch the non-atomic recovery bug!
    let mut buggy_losses = 0usize;
    let mut double_cuts_checked = 0usize;
    for cut in &cuts {
        let mut recovering = cut.vfs.clone();
        recover_buggy(&mut recovering);
        let crash2_images = recovering.enumerate_crash_images(4, Seed64(99));
        for c2 in &crash2_images {
            double_cuts_checked += 1;
            if !has_committed_record(&c2.vfs) {
                buggy_losses += 1;
            }
        }
    }
    println!(
        "2. Double-Crash (BUGGY recovery): caught {buggy_losses}/{double_cuts_checked} data-loss cuts!"
    );
    assert!(
        buggy_losses > 0,
        "Pathfinder double-crash must catch the non-atomic recovery bug"
    );

    // 3. Double-Crash (FIXED atomic recovery): 0 data losses across every cut!
    let mut fixed_losses = 0usize;
    let mut fixed_checked = 0usize;
    for cut in &cuts {
        let mut recovering = cut.vfs.clone();
        recover_fixed(&mut recovering);
        let crash2_images = recovering.enumerate_crash_images(4, Seed64(99));
        for c2 in &crash2_images {
            fixed_checked += 1;
            if !has_committed_record(&c2.vfs) {
                fixed_losses += 1;
            }
        }
    }
    println!(
        "3. Double-Crash (FIXED atomic recovery): {fixed_losses}/{fixed_checked} data-loss cuts (VERIFIED SAFE)"
    );
    assert_eq!(fixed_losses, 0);

    // 4. Fail-Slow DiskLatencyModel demonstration
    let latency = DiskLatencyModel {
        base_read_ns: 50_000,
        base_write_ns: 100_000,
        base_sync_ns: 1_000_000,
        slow_prob_ppm: 250_000,
        slow_multiplier: 40,
    };
    let mut disk_rng = Seed64(7).derive_disk_rng(NodeId(0));
    let samples: Vec<u64> = (0..16)
        .map(|_| latency.sample_latency_ns(DiskOpKind::Sync, &mut disk_rng))
        .collect();
    let slow_spikes = samples
        .iter()
        .filter(|&&ns| ns > latency.base_sync_ns)
        .count();
    println!(
        "4. Fail-Slow DiskLatencyModel: {slow_spikes}/16 fsyncs hit 40x tail spike (40ms vs 1ms)"
    );
    assert!(slow_spikes > 0);

    // 5. Protocol-Honest TCP short-read chunking & monotonic jitter + UDP loss/dup
    let mut hub = DetSocketHub::new();
    hub.set_pathology_seed(Seed64(123));
    hub.set_default_delay_ns(500_000);
    hub.set_tcp_pathology(TcpPathologyConfig {
        max_jitter_ns: 2_000_000,
        clog_prob_ppm: 200_000,
        clog_duration_ns: 5_000_000,
        max_read_chunk_bytes: Some(3),
        rst_prob_ppm: 0,
    });
    hub.set_udp_pathology(UdpPathologyConfig {
        loss_ppm: 250_000,
        duplicate_ppm: 250_000,
        max_jitter_ns: 0,
    });

    let srv = hub.create_tcp(NodeId(0));
    let addr = VirtAddr::v4([10, 0, 0, 1], 7000);
    hub.start_bind(srv, addr).unwrap();
    hub.finish_bind(srv).unwrap();
    hub.start_listen(srv, 8).unwrap();
    hub.finish_listen(srv).unwrap();

    let cli = hub.create_tcp(NodeId(1));
    hub.start_connect(cli, addr).unwrap();
    while let Some(next_ns) = hub.next_delivery_ns() {
        hub.deliver_ready(SimTimeNs(next_ns));
    }
    hub.finish_connect(cli).unwrap();
    let accepted = hub.accept(srv).unwrap();

    hub.send_at(cli, COMMITTED_RECORD, SimTimeNs(100)).unwrap();
    while let Some(next_ns) = hub.next_delivery_ns() {
        hub.deliver_ready(SimTimeNs(next_ns));
    }
    let mut reassembled = Vec::new();
    let mut recv_calls = 0usize;
    loop {
        match hub.recv(accepted, 1024) {
            Ok(chunk) => {
                assert!(chunk.len() <= 3);
                recv_calls += 1;
                reassembled.extend_from_slice(&chunk);
            }
            Err(SocketErr::WouldBlock) => break,
            Err(e) => panic!("unexpected tcp recv error: {e:?}"),
        }
    }
    assert_eq!(reassembled, COMMITTED_RECORD);
    println!(
        "5. Protocol-Honest TCP Chaos: {} bytes reassembled cleanly across {} short-read chunks (0 corruption, 0 reordering)",
        reassembled.len(),
        recv_calls
    );
}
