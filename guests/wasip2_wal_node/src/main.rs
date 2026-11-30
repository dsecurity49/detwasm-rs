use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "write".to_string());

    // Exercise wasi:clocks/wall-clock, wasi:clocks/monotonic-clock, and wasi:io/poll via std::thread::sleep.
    let wall_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock")
        .as_millis();
    let mono_start = Instant::now();
    std::thread::sleep(Duration::from_millis(250));
    let elapsed_ms = mono_start.elapsed().as_millis();
    let wall_after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock after")
        .as_millis();

    // Exercise wasi:random/insecure-seed via Rust std HashMap's RandomState.
    let mut h = RandomState::new().build_hasher();
    h.write_u64(0xCAFE_BABE);
    let rand_hash = h.finish();

    if mode == "write" {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open("/wal.dat")
            .expect("open /wal.dat");

        // Record A: 1024 bytes (2 sectors) — explicitly fsynced!
        let rec_a = vec![b'A'; 1024];
        f.write_all(&rec_a).expect("write rec_a");
        f.sync_all().expect("sync_all rec_a");

        // Record B: 2048 bytes (4 sectors) — intentionally NOT fsynced!
        let rec_b = vec![b'B'; 2048];
        f.write_all(&rec_b).expect("write rec_b");

        println!(
            "MODE=write wall_before={wall_before} wall_after={wall_after} elapsed_ms={elapsed_ms} rand_hash={rand_hash:016x} wrote=3072"
        );
    } else if mode == "recover" {
        let mut f = File::open("/wal.dat").expect("reopen /wal.dat");
        let mut data = Vec::new();
        f.read_to_end(&mut data).expect("read /wal.dat");

        let rec_a_intact = data.len() >= 1024 && data[..1024].iter().all(|&b| b == b'A');
        let rec_b_bytes = data.iter().skip(1024).filter(|&&b| b == b'B').count();
        let rec_b_full = data.len() == 3072 && rec_b_bytes == 2048;

        println!(
            "MODE=recover len={} rec_a_intact={} rec_b_bytes={} rec_b_full={} wall_after={wall_after} rand_hash={rand_hash:016x}",
            data.len(),
            rec_a_intact,
            rec_b_bytes,
            rec_b_full,
        );
    } else {
        eprintln!("unknown mode: {mode}");
        std::process::exit(2);
    }
}
