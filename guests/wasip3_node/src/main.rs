use std::collections::hash_map::RandomState;
use std::fs::{File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn main() {
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_millis(250));
    let elapsed_ms = t0.elapsed().as_millis();

    let wall_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("wall clock")
        .as_secs();

    let mut hasher = RandomState::new().build_hasher();
    hasher.write(b"detwasm-wasip3");
    let rand_hash = hasher.finish();

    // Write + sync_all durable file and an un-fsynced volatile file.
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open("/durable.txt")
            .expect("open durable.txt");
        f.write_all(b"wasi03-durable-ok").expect("write durable");
        f.sync_all().expect("sync_all durable");
    }
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open("/volatile.txt")
            .expect("open volatile.txt");
        f.write_all(b"wasi03-volatile").expect("write volatile");
    }

    let mut readback = String::new();
    File::open("/durable.txt")
        .expect("reopen durable.txt")
        .read_to_string(&mut readback)
        .expect("read durable.txt");

    println!(
        "WASIP3_OK elapsed_ms={elapsed_ms} wall_secs={wall_secs} rand={rand_hash:016x} file={readback}"
    );
}
