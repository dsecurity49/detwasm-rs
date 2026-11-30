use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn main() {
    let role = std::env::args().nth(1).unwrap_or_else(|| "server".to_string());
    let addr = std::env::args().nth(2).unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let start = Instant::now();

    if role == "server" {
        let listener = TcpListener::bind(&addr).expect("bind addr");
        let (mut stream, peer) = listener.accept().expect("accept client");
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).expect("server read");
        let msg = String::from_utf8_lossy(&buf[..n]).to_string();

        // Simulate 50ms of server-side work on the shared virtual clock.
        std::thread::sleep(Duration::from_millis(50));
        let reply = format!("ECHO:{msg}");
        stream.write_all(reply.as_bytes()).expect("server write");
        stream.flush().expect("server flush");

        println!(
            "SERVER_RECV={msg} peer={} elapsed_ms={}",
            peer.ip(),
            start.elapsed().as_millis()
        );
    } else if role == "client" {
        // Wait 25ms virtual time so Node 0 binds and listens first.
        std::thread::sleep(Duration::from_millis(25));
        let mut stream = TcpStream::connect(&addr).expect("connect addr");
        stream.write_all(b"DETWASM-PING").expect("client write");
        stream.flush().expect("client flush");

        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).expect("client read");
        let reply = String::from_utf8_lossy(&buf[..n]).to_string();

        println!(
            "CLIENT_RECV={reply} elapsed_ms={}",
            start.elapsed().as_millis()
        );
    } else {
        eprintln!("unknown role: {role}");
        std::process::exit(2);
    }
}
