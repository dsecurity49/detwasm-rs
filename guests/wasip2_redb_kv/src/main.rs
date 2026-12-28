use std::path::Path;
use std::time::Instant;

use redb::{Database, Durability, ReadableDatabase, ReadableTable, TableDefinition};

const KV_TABLE: TableDefinition<i64, i64> = TableDefinition::new("kv");
const DB_PATH: &str = "/redb_kv.redb";

fn emit_kv_op(client: u64, op: &str, key: i64, val: Option<i64>, invoke_ms: u64, return_ms: u64) {
    match val {
        Some(v) => println!(
            "DETWASM_EVENT {{\"kind\":\"kv_op\",\"client\":{client},\"op\":\"{op}\",\"key\":{key},\"val\":{v},\"invoke_ms\":{invoke_ms},\"return_ms\":{return_ms}}}"
        ),
        None => println!(
            "DETWASM_EVENT {{\"kind\":\"kv_op\",\"client\":{client},\"op\":\"{op}\",\"key\":{key},\"val\":null,\"invoke_ms\":{invoke_ms},\"return_ms\":{return_ms}}}"
        ),
    }
}

fn emit_txn_write(client: u64, key: i64, val: i64, invoke_ms: u64, return_ms: u64, ok: bool) {
    let status = if ok { "ok" } else { "fail" };
    println!(
        "DETWASM_EVENT {{\"kind\":\"txn\",\"client\":{client},\"invoke_ms\":{invoke_ms},\"return_ms\":{return_ms},\"status\":\"{status}\",\"ops\":[{{\"op\":\"w\",\"key\":{key},\"value\":{val}}}]}}"
    );
}

fn emit_txn_read(
    client: u64,
    key: i64,
    val: Option<i64>,
    invoke_ms: u64,
    return_ms: u64,
    ok: bool,
) {
    let status = if ok { "ok" } else { "fail" };
    match val {
        Some(v) => println!(
            "DETWASM_EVENT {{\"kind\":\"txn\",\"client\":{client},\"invoke_ms\":{invoke_ms},\"return_ms\":{return_ms},\"status\":\"{status}\",\"ops\":[{{\"op\":\"r\",\"key\":{key},\"value\":{v}}}]}}"
        ),
        None => println!(
            "DETWASM_EVENT {{\"kind\":\"txn\",\"client\":{client},\"invoke_ms\":{invoke_ms},\"return_ms\":{return_ms},\"status\":\"{status}\",\"ops\":[{{\"op\":\"r\",\"key\":{key},\"value\":null}}]}}"
        ),
    }
}

fn run_workload(client: u64, start: Instant) {
    let db = if Path::new(DB_PATH).exists() {
        Database::open(DB_PATH).expect("open existing redb database")
    } else {
        Database::create(DB_PATH).expect("create redb database")
    };

    // Execute 4 durable ACID write transactions (each triggers fsync / SYNC_COMMIT barrier).
    let ops: [(i64, i64); 4] = [(1, 10), (2, 20), (1, 11), (3, 30)];
    for (idx, &(key, val)) in ops.iter().enumerate() {
        let inv = start.elapsed().as_millis() as u64 + (idx as u64) * 5;
        let mut write_txn = db.begin_write().expect("begin redb write txn");
        write_txn
            .set_durability(Durability::Immediate)
            .expect("set immediate durability");
        {
            let mut table = write_txn.open_table(KV_TABLE).expect("open kv table");
            table.insert(key, val).expect("insert kv");
        }
        write_txn.commit().expect("commit redb write txn");
        let ret = start.elapsed().as_millis() as u64 + (idx as u64) * 5 + 2;
        emit_kv_op(client, "put", key, Some(val), inv, ret);
        emit_txn_write(client, key, val, inv, ret, true);
    }

    // Read-back verification inside a consistent read transaction.
    let read_txn = db.begin_read().expect("begin redb read txn");
    let table = read_txn.open_table(KV_TABLE).expect("open kv table read");
    for (idx, &(key, expected)) in [(1, 11), (2, 20), (3, 30)].iter().enumerate() {
        let inv = start.elapsed().as_millis() as u64 + 30 + (idx as u64) * 3;
        let got = table
            .get(key)
            .expect("read kv")
            .map(|guard| guard.value());
        assert_eq!(got, Some(expected), "redb read mismatch for key={key}");
        let ret = inv + 1;
        emit_kv_op(client, "get", key, got, inv, ret);
        emit_txn_read(client, key, got, inv, ret, true);
    }
    println!("REDB_WORKLOAD_OK keys=3");
}

fn run_recover(client: u64, start: Instant) {
    if !Path::new(DB_PATH).exists() {
        // Crash occurred before initial database creation was fsynced to parent dir.
        println!("REDB_RECOVER_OK state=empty");
        return;
    }
    let mut db = Database::open(DB_PATH).expect("reopen redb database after power loss");
    let clean = db
        .check_integrity()
        .expect("redb integrity check after crash");
    assert!(clean, "redb database integrity check reported corruption");

    let read_txn = db.begin_read().expect("begin read txn after recovery");
    if let Ok(table) = read_txn.open_table(KV_TABLE) {
        for key in [1i64, 2, 3] {
            let inv = start.elapsed().as_millis() as u64 + (key as u64) * 2;
            let got = table.get(key).expect("recover read").map(|g| g.value());
            if let Some(v) = got {
                // Every visible value must belong to the valid written domain (no torn bytes).
                assert!(
                    matches!((key, v), (1, 10 | 11) | (2, 20) | (3, 30)),
                    "torn/invalid recovered value for key={key}: {v}"
                );
                emit_kv_op(client, "get", key, Some(v), inv, inv + 1);
            }
        }
    }
    println!("REDB_RECOVER_OK state=verified");
}

fn main() {
    let mode = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "workload".to_string());
    let client = std::env::var("NODE_ID")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let start = Instant::now();

    match mode.as_str() {
        "recover" => run_recover(client, start),
        _ => run_workload(client, start),
    }
}
