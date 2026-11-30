use std::fs::OpenOptions;
use std::io::Write;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let role = std::env::args().nth(1).unwrap_or_else(|| "server".to_string());
    let addr = std::env::args()
        .nth(2)
        .unwrap_or_else(|| "127.0.0.1:8181".to_string());
    let start = Instant::now();

    if role == "server" {
        let listener = TcpListener::bind(&addr).await.expect("tokio bind");
        let (mut stream, peer) = listener.accept().await.expect("tokio accept");

        // Exercise tokio::spawn + tokio::sync::oneshot + tokio::time::sleep on virtual clock.
        let (tx, rx) = oneshot::channel();
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.expect("tokio server read");
            let msg = String::from_utf8_lossy(&buf[..n]).to_string();

            // Persist via std::fs (intercepted by DetVfs with ALICE/torn-write faults).
            let mut wal = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open("/tokio_wal.log")
                .expect("open wal");
            wal.write_all(msg.as_bytes()).expect("write wal");
            wal.sync_all().expect("sync wal");

            tokio::time::sleep(Duration::from_millis(40)).await;
            let reply = format!("TOKIO_ECHO:{msg}");
            stream
                .write_all(reply.as_bytes())
                .await
                .expect("tokio server write");
            stream.flush().await.expect("tokio server flush");
            let _ = tx.send(msg);
        });

        let msg = rx.await.expect("oneshot recv");
        println!(
            "TOKIO_SERVER_OK msg={msg} peer={} elapsed_ms={}",
            peer.ip(),
            start.elapsed().as_millis()
        );
    } else if role == "client" {
        tokio::time::sleep(Duration::from_millis(20)).await;
        let mut stream = TcpStream::connect(&addr).await.expect("tokio connect");
        stream
            .write_all(b"HELLO-TOKIO-WASI")
            .await
            .expect("tokio client write");
        stream.flush().await.expect("tokio client flush");

        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).await.expect("tokio client read");
        let reply = String::from_utf8_lossy(&buf[..n]).to_string();
        println!(
            "TOKIO_CLIENT_OK reply={reply} elapsed_ms={}",
            start.elapsed().as_millis()
        );
    } else {
        eprintln!("unknown role: {role}");
        std::process::exit(2);
    }
}
