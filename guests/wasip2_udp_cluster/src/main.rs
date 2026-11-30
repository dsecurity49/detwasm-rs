use std::net::UdpSocket;
use std::time::{Duration, Instant};

fn main() {
    let role = std::env::args().nth(1).unwrap_or_else(|| "server".to_string());
    let addr = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "127.0.0.1:8282".to_string());
    let start = Instant::now();

    if role == "server" {
        let sock = UdpSocket::bind(&addr).expect("udp bind server");
        let mut buf = [0u8; 64];
        let (n, peer) = sock.recv_from(&mut buf).expect("udp server recv_from");
        let msg = String::from_utf8_lossy(&buf[..n]).to_string();
        std::thread::sleep(Duration::from_millis(15));
        let reply = format!("UDP_ECHO:{msg}");
        sock.send_to(reply.as_bytes(), peer)
            .expect("udp server send_to");
        println!(
            "UDP_SERVER_OK msg={msg} peer={} elapsed_ms={}",
            peer.ip(),
            start.elapsed().as_millis()
        );
    } else if role == "client" {
        let bind_addr = if addr.starts_with('[') {
            "[::1]:0"
        } else {
            "127.0.0.1:0"
        };
        let sock = UdpSocket::bind(bind_addr).expect("udp bind client");
        // First datagram at t=10ms (may be dropped if link is partitioned); second at t=40ms.
        std::thread::sleep(Duration::from_millis(10));
        sock.send_to(b"DGRAM-1", &addr).expect("udp send 1");
        std::thread::sleep(Duration::from_millis(30));
        sock.send_to(b"DGRAM-2", &addr).expect("udp send 2");

        let mut buf = [0u8; 64];
        let (n, _) = sock.recv_from(&mut buf).expect("udp client recv_from");
        let reply = String::from_utf8_lossy(&buf[..n]).to_string();
        println!(
            "UDP_CLIENT_OK reply={reply} elapsed_ms={}",
            start.elapsed().as_millis()
        );
    } else {
        eprintln!("unknown role: {role}");
        std::process::exit(2);
    }
}
