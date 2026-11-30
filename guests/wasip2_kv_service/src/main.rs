use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

const ADDR: &str = "127.0.0.1:9100";
const WAL_PATH: &str = "/kv.wal";

fn load_wal() -> BTreeMap<i32, i32> {
    let mut map = BTreeMap::new();
    let Ok(mut f) = File::open(WAL_PATH) else {
        return map;
    };
    let mut text = String::new();
    if f.read_to_string(&mut text).is_ok() {
        for line in text.lines() {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() == 2 {
                if let (Ok(k), Ok(v)) = (parts[0].parse::<i32>(), parts[1].parse::<i32>()) {
                    map.insert(k, v);
                }
            }
        }
    }
    map
}

fn read_line_raw(stream: &mut TcpStream) -> Option<String> {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => {
                if buf.is_empty() {
                    return None;
                }
                break;
            }
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                buf.push(byte[0]);
            }
            Err(_) => return None,
        }
    }
    Some(String::from_utf8_lossy(&buf).trim().to_string())
}

fn run_server(bug_no_fsync: bool) {
    let mut store = load_wal();
    let listener = TcpListener::bind(ADDR).expect("bind kv server");
    loop {
        let (mut stream, _) = listener.accept().expect("accept client");
        while let Some(line) = read_line_raw(&mut stream) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            match parts.as_slice() {
                ["PUT", k_s, v_s] => {
                    let k: i32 = k_s.parse().unwrap();
                    let v: i32 = v_s.parse().unwrap();
                    let mut f = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(WAL_PATH)
                        .expect("open wal");
                    writeln!(f, "{k} {v}").expect("append wal");
                    if !bug_no_fsync {
                        f.sync_all().expect("sync_all wal");
                    }
                    store.insert(k, v);
                    writeln!(stream, "OK").expect("reply OK");
                    stream.flush().expect("flush");
                }
                ["GET", k_s] => {
                    let k: i32 = k_s.parse().unwrap();
                    match store.get(&k) {
                        Some(v) => writeln!(stream, "VAL {v}").expect("reply VAL"),
                        None => writeln!(stream, "NONE").expect("reply NONE"),
                    }
                    stream.flush().expect("flush");
                }
                ["QUIT"] => {
                    return;
                }
                _ => {
                    writeln!(stream, "ERR").expect("reply ERR");
                    stream.flush().expect("flush");
                }
            }
        }
    }
}

fn send_cmd(stream: &mut TcpStream, cmd: &str) -> String {
    writeln!(stream, "{cmd}").expect("write cmd");
    stream.flush().expect("flush cmd");
    read_line_raw(stream).expect("read resp")
}

fn run_client() {
    let t0 = Instant::now();
    // Wait 10ms for server to bind.
    std::thread::sleep(Duration::from_millis(10));

    // Op 1: PUT 1 42 -> must be acknowledged before crash at t=40ms.
    let inv1 = t0.elapsed().as_millis();
    {
        let mut s = TcpStream::connect(ADDR).expect("connect for PUT");
        let resp1 = send_cmd(&mut s, "PUT 1 42");
        let ret1 = t0.elapsed().as_millis();
        println!("OP PUT 1 42 {resp1} {inv1} {ret1}");
    }

    // Wait across the scheduled power-loss crash + clean process restart at t=40ms.
    std::thread::sleep(Duration::from_millis(50));

    // Op 2: Reconnect to restarted server and verify acknowledged write survived!
    let inv2 = t0.elapsed().as_millis();
    {
        let mut s = TcpStream::connect(ADDR).expect("reconnect after crash");
        let resp2 = send_cmd(&mut s, "GET 1");
        let ret2 = t0.elapsed().as_millis();
        println!("OP GET 1 {resp2} {inv2} {ret2}");
        let _ = writeln!(s, "QUIT");
        let _ = s.flush();
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("server") => {
            let bug_no_fsync = args.iter().any(|a| a == "--bug-no-fsync");
            run_server(bug_no_fsync);
        }
        Some("client") => run_client(),
        other => {
            eprintln!("usage: server [--bug-no-fsync] | client (got {other:?})");
            std::process::exit(2);
        }
    }
}
