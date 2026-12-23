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
