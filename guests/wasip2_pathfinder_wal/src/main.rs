//! Real WASI Preview 2 WAL + Checkpoint storage engine guest for `detwasm pathfinder --double-crash`.
//!
//! Modes:
//! - `workload`: writes a checksummed committed record to `/wal.log`, fsyncs file + `/`, then
//!   appends uncommitted tail writes in the volatile page cache.
//! - `recover-buggy`: copies WAL to `/checkpoint.dat` and unlinks `/wal.log` *before* fsyncing
//!   `/checkpoint.dat` — passes single-crash recovery, but loses committed data on Double-Crash!
//! - `recover-fixed`: writes `/checkpoint.tmp` -> `sync_all()` -> `rename` -> `sync_dir("/")`
//!   before unlinking `/wal.log` — survives every single-crash and double-crash cut.

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::process;

const RECORD: &[u8] = b"TXN=0001:ALICE->BOB:500|CRC=9A4E\n";

fn sync_root_dir() {
    if let Ok(d) = File::open("/") {
        let _ = d.sync_all();
    }
}

fn has_valid_record(path: &str) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return false;
    }
    buf.starts_with(RECORD)
}

fn main() {
    let mode = env::args().nth(1).unwrap_or_else(|| "workload".to_string());
    match mode.as_str() {
        "workload" => {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open("/wal.log")
                .expect("open /wal.log");
            f.write_all(RECORD).expect("write committed record");
            f.sync_all().expect("sync /wal.log");
            sync_root_dir();

            // Uncommitted tail spanning multiple 512B sectors in volatile page cache.
            let tail = vec![b'U'; 1536];
            f.write_all(&tail).expect("write uncommitted tail");
            println!("WORKLOAD_OK");
        }
        "recover-buggy" => {
            let wal_ok = has_valid_record("/wal.log");
            let cp_ok = has_valid_record("/checkpoint.dat");
            if !wal_ok && !cp_ok {
                println!("DETWASM_ALWAYS durability 0");
                process::exit(1);
            }
            if wal_ok {
                let mut cp = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open("/checkpoint.dat")
                    .expect("open /checkpoint.dat");
                cp.write_all(RECORD).expect("write checkpoint");
                // BUG: unlinks WAL and syncs `/` BEFORE fsyncing /checkpoint.dat!
                let _ = fs::remove_file("/wal.log");
                sync_root_dir();
            }
            println!("DETWASM_ALWAYS durability 1");
        }
        "recover-fixed" => {
            let wal_ok = has_valid_record("/wal.log");
            let cp_ok = has_valid_record("/checkpoint.dat");
            if !wal_ok && !cp_ok {
                println!("DETWASM_ALWAYS durability 0");
                process::exit(1);
            }
            if wal_ok {
                let mut tmp = OpenOptions::new()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .open("/checkpoint.tmp")
                    .expect("open /checkpoint.tmp");
                tmp.write_all(RECORD).expect("write checkpoint.tmp");
                tmp.sync_all().expect("sync checkpoint.tmp");
                drop(tmp);
                fs::rename("/checkpoint.tmp", "/checkpoint.dat").expect("rename checkpoint");
                if let Ok(cp) = OpenOptions::new().write(true).open("/checkpoint.dat") {
                    let _ = cp.sync_all();
                }
                sync_root_dir();
                let _ = fs::remove_file("/wal.log");
                sync_root_dir();
            }
            println!("DETWASM_ALWAYS durability 1");
        }
        other => {
            eprintln!("unknown mode: {other}");
            process::exit(2);
        }
    }
}
