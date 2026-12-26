//! WebSockets through `reverse_proxy`, where an app is down or speaks something else as well.

use nginr::server::Server;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

mod common;
use common::free_port;

async fn start(global: &str, src: &str) -> Arc<Server> {
    nginr::init_crypto();
    let tmp = tempfile::tempdir().unwrap();
    let src = format!(
        "{{\n\tadmin off\n\tstorage {}\n{global}}}\n{src}",
        tmp.path().display()
    );
    std::mem::forget(tmp);
    let rt = nginr::config::build::load_str(&src, "test")
        .unwrap_or_else(|e| panic!("config: {e}\n{src}"));
    let s = Server::new(rt, None);
    s.start().await.unwrap();
    s
}

/// Takes the upgrade and sends back what it gets.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut b = [0; 4096];
                let _ = s.read(&mut b).await;
                let head = "HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n";
                let _ = s.write_all(head.as_bytes()).await;
                while let Ok(n) = s.read(&mut b).await {
                    if n == 0 || s.write_all(&b[..n]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    port
}

/// Open a WebSocket and send something through it.
async fn works(port: u16) {
    let talk = async {
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let ask = "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n";
        c.write_all(ask.as_bytes()).await.unwrap();
        let mut b = [0; 1024];
        let n = c.read(&mut b).await.unwrap();
        let head = String::from_utf8_lossy(&b[..n]).into_owned();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        c.write_all(b"ping").await.unwrap();
        let n = c.read(&mut b).await.unwrap();
        assert_eq!(&b[..n], b"ping");
    };
    tokio::time::timeout(Duration::from_secs(10), talk)
        .await
        .expect("a tunnel in time");
}

#[tokio::test(flavor = "multi_thread")]
async fn to_an_app_that_also_speaks_http2() {
    let app = echo().await;
    let (tls, plain, front, front2) = (free_port(), free_port(), free_port(), free_port());
    let _app = start(
        &format!(
            "\thttp_port {}\n\thttps_port {tls}\n\tservers {{\n\t\tprotocols h1 h2 h2c\n\t}}\n",
            free_port()
        ),
        &format!(
            "https://localhost:{tls} {{\n\ttls internal\n\treverse_proxy 127.0.0.1:{app}\n}}\n\
             http://localhost:{plain} {{\n\treverse_proxy 127.0.0.1:{app}\n}}\n"
        ),
    )
    .await;
    let _front = start(
        "",
        &format!(
            "http://localhost:{front} {{\n\treverse_proxy https://localhost:{tls} {{\n\t\ttransport http {{\n\t\t\ttls_insecure_skip_verify\n\t\t}}\n\t}}\n}}\n\
             http://localhost:{front2} {{\n\treverse_proxy h2c://localhost:{plain}\n}}\n"
        ),
    )
    .await;
    works(front).await;
    works(front2).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn goes_to_the_next_app_when_one_is_down() {
    let app = echo().await;
    let (dead, p) = (free_port(), free_port());
    let _s = start(
        "",
        &format!(":{p} {{\n\treverse_proxy 127.0.0.1:{dead} 127.0.0.1:{app} {{\n\t\tlb_policy first\n\t}}\n}}\n"),
    )
    .await;
    for _ in 0..3 {
        works(p).await;
    }
}
