use std::sync::atomic::{AtomicU32, Ordering};

/// A port nobody else gets. Asking the system for one and closing it again is not enough:
/// tests run side by side, it may hand the same port out twice, and with SO_REUSEPORT two
/// servers can then share it without an error. These ports lie below the range the system
/// picks from, and every test process has its own part of them.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // a machine without IPv6 has only one address to check
    let v6 = std::net::TcpListener::bind(("::1", 0)).is_ok();
    for _ in 0..100 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = (10_000 + (std::process::id() % 200) * 100 + n % 100) as u16;
        if (!v6 || std::net::TcpListener::bind(("::", port)).is_ok())
            && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
    panic!("no free port");
}

/// How much the system takes for a reader that stopped after the beginning.
#[allow(dead_code)]
pub async fn swallowed() -> usize {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut c = tokio::net::TcpStream::connect(l.local_addr().unwrap())
        .await
        .unwrap();
    let (mut s, _) = l.accept().await.unwrap();
    let _ = socket2::SockRef::from(&s).set_send_buffer_size(4096);
    let reader = tokio::spawn(async move {
        let mut b = vec![0; 64 * 1024];
        c.read_exact(&mut b).await.unwrap();
        std::future::pending::<()>().await;
        drop(c);
    });
    let (mut n, b) = (0, [0; 4096]);
    let wait = std::time::Duration::from_millis(500);
    while let Ok(Ok(w)) = tokio::time::timeout(wait, s.write(&b)).await {
        n += w;
    }
    reader.abort();
    n
}
