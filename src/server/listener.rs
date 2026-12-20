//! Socket setup and listener inheritance for zero-downtime binary upgrades.

use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;

pub const INHERIT_ENV: &str = "NGINR_INHERIT_FDS";
pub const PARENT_ENV: &str = "NGINR_PARENT_PID";

/// Listeners handed down by a parent process (`addr=fd,fd;addr=fd`).
static INHERITED: LazyLock<parking_lot::Mutex<HashMap<SocketAddr, Vec<i32>>>> =
    LazyLock::new(|| {
        let mut m = HashMap::new();
        if let Ok(v) = std::env::var(INHERIT_ENV) {
            for part in v.split(';').filter(|p| !p.is_empty()) {
                if let Some((a, fds)) = part.rsplit_once('=')
                    && let Ok(a) = a.parse()
                {
                    let fds: Vec<i32> = fds.split(',').filter_map(|f| f.parse().ok()).collect();
                    m.insert(a, fds);
                }
            }
        }
        parking_lot::Mutex::new(m)
    });

/// One listening socket per worker. On Linux each is its own SO_REUSEPORT socket so the
/// kernel balances connections across workers (nginx `listen ... reuseport`). Elsewhere the
/// workers share one socket.
pub fn bind_group(addr: SocketAddr, n: usize) -> std::io::Result<Vec<std::net::TcpListener>> {
    let mut out = Vec::with_capacity(n);
    #[cfg(unix)]
    if let Some(fds) = INHERITED.lock().remove(&addr) {
        use std::os::fd::FromRawFd;
        for fd in fds {
            // SAFETY: the fd was passed to us by our parent process specifically for this
            // address and is not owned by anything else in this process.
            let l = unsafe { std::net::TcpListener::from_raw_fd(fd) };
            l.set_nonblocking(true)?;
            set_cloexec(fd, true);
            out.push(l);
        }
        tracing::info!(%addr, count = out.len(), "inherited listener(s) from parent process");
    }
    let reuseport = cfg!(target_os = "linux") && n > 1;
    if out.is_empty() {
        out.push(bind_one(addr, reuseport)?);
    }
    while out.len() < n {
        let extra = if reuseport {
            bind_one(out[0].local_addr()?, true)?
        } else {
            out[0].try_clone()?
        };
        out.push(extra);
    }
    Ok(out)
}

fn bind_one(addr: SocketAddr, reuseport: bool) -> std::io::Result<std::net::TcpListener> {
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    #[cfg(all(unix, not(target_os = "solaris"), not(target_os = "illumos")))]
    if reuseport {
        sock.set_reuse_port(true)?;
    }
    if addr.is_ipv6() && addr.ip().is_unspecified() {
        // dual-stack: [::] also accepts IPv4
        let _ = sock.set_only_v6(false);
    }
    sock.set_tcp_nodelay(true)?;
    sock.set_nonblocking(true)?;
    match sock.bind(&addr.into()) {
        Ok(()) => {}
        Err(e)
            if addr.is_ipv6()
                && addr.ip().is_unspecified()
                && e.kind() == std::io::ErrorKind::AddrNotAvailable =>
        {
            // host without IPv6: fall back to 0.0.0.0
            return bind_one(
                SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), addr.port()),
                reuseport,
            );
        }
        Err(e) => {
            let hint = if e.kind() == std::io::ErrorKind::PermissionDenied && addr.port() < 1024 {
                " (ports below 1024 need root or CAP_NET_BIND_SERVICE; on Linux: sudo setcap cap_net_bind_service=+ep $(which nginr))"
            } else if e.kind() == std::io::ErrorKind::AddrInUse {
                " (another process is using this port)"
            } else {
                ""
            };
            return Err(std::io::Error::new(
                e.kind(),
                format!("binding {addr}: {e}{hint}"),
            ));
        }
    }
    sock.listen(4096)?;
    Ok(sock.into())
}

#[cfg(unix)]
pub fn set_cloexec(fd: i32, on: bool) {
    // SAFETY: fcntl on a valid fd with F_GETFD/F_SETFD has no memory-safety implications.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            let nf = if on {
                flags | libc::FD_CLOEXEC
            } else {
                flags & !libc::FD_CLOEXEC
            };
            libc::fcntl(fd, libc::F_SETFD, nf);
        }
    }
}
