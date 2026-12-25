//! Socket setup and listener inheritance for zero-downtime binary upgrades.

use socket2::{Domain, Protocol, Socket, Type};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

/// Socket option numbers differ on a few rare architectures, so steering stays off there.
#[cfg(target_os = "linux")]
const STEERABLE: bool = cfg!(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "riscv64"
));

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

/// Close what the parent handed down for addresses that are no longer in the config. Left
/// open, they would take connections that nobody answers.
#[cfg(unix)]
pub fn close_unused() {
    use std::os::fd::FromRawFd;
    for (addr, fds) in INHERITED.lock().drain() {
        for fd in fds {
            // SAFETY: as in `bind_group`, and `drain` hands each fd out once.
            drop(unsafe { std::net::TcpListener::from_raw_fd(fd) });
        }
        tracing::info!(%addr, "closed an inherited listener that is not in the config");
    }
}

/// One listening socket per worker. On Linux each is its own SO_REUSEPORT socket so the
/// kernel balances connections across workers (nginx `listen ... reuseport`). Elsewhere the
/// workers share one socket. One worker does the same, because a later config may listen on
/// this port on another address too, which Linux allows only if both sockets say so. `steer`:
/// give a connection to the worker on the CPU its packets arrive on.
pub fn bind_group(
    addr: SocketAddr,
    n: usize,
    steer: bool,
) -> std::io::Result<Vec<std::net::TcpListener>> {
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
    let reuseport = cfg!(target_os = "linux");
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
    #[cfg(target_os = "linux")]
    if STEERABLE && reuseport && out.len() == n && super::workers::pinned() {
        match steer {
            true => steer_by_cpu(&out[0], n),
            // the sockets of a parent process may have it
            false => unsteer(&out[0]),
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = steer;
    Ok(out)
}

/// Same value on every architecture this is compiled for.
#[cfg(target_os = "linux")]
const SO_DETACH_REUSEPORT_BPF: libc::c_int = 68;

/// Undo [`steer_by_cpu`] for the whole group this listener belongs to.
#[cfg(target_os = "linux")]
pub fn unsteer(l: &impl std::os::fd::AsRawFd) {
    let zero: libc::c_int = 0;
    // SAFETY: plain setsockopt with a valid int argument on a live fd. Fails harmlessly
    // when no program is attached.
    unsafe {
        libc::setsockopt(
            l.as_raw_fd(),
            libc::SOL_SOCKET,
            SO_DETACH_REUSEPORT_BPF,
            &zero as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

/// Make the kernel hand each new connection to the listening socket whose index is the
/// CPU that received the SYN. With worker i pinned to CPU i, packets, socket and worker
/// then share a core for the life of the connection. Without this the kernel hashes
/// connections across the sockets and most are served from a different core than the one
/// their packets arrive on.
#[cfg(target_os = "linux")]
fn steer_by_cpu(first: &std::net::TcpListener, n: usize) {
    use std::os::fd::AsRawFd;
    const LD_W_ABS: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const MOD_K: u16 = 0x94; // BPF_ALU | BPF_MOD | BPF_K
    const RET_A: u16 = 0x16; // BPF_RET | BPF_A
    const AD_CPU: u32 = (libc::SKF_AD_OFF + libc::SKF_AD_CPU) as u32;
    let mut code = [
        libc::sock_filter {
            code: LD_W_ABS,
            jt: 0,
            jf: 0,
            k: AD_CPU,
        },
        libc::sock_filter {
            code: MOD_K,
            jt: 0,
            jf: 0,
            k: n as u32,
        },
        libc::sock_filter {
            code: RET_A,
            jt: 0,
            jf: 0,
            k: 0,
        },
    ];
    let prog = libc::sock_fprog {
        len: code.len() as u16,
        filter: code.as_mut_ptr(),
    };
    // SAFETY: `prog` points at `code`, which outlives the call. The kernel copies the
    // program before setsockopt returns.
    let r = unsafe {
        libc::setsockopt(
            first.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_REUSEPORT_CBPF,
            &prog as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if r != 0 {
        tracing::debug!(
            "connection steering unavailable: {}",
            std::io::Error::last_os_error()
        );
    }
}

/// Whether `addr` is every address and the machine has only the old ones. The kernel says so
/// when the socket is made, with `ipv6.disable=1`, or when it is bound.
pub fn without_ipv6(addr: SocketAddr, e: &std::io::Error) -> bool {
    addr.is_ipv6()
        && addr.ip().is_unspecified()
        && (e.kind() == std::io::ErrorKind::AddrNotAvailable
            || e.raw_os_error() == Some(libc::EAFNOSUPPORT))
}

fn bind_one(addr: SocketAddr, reuseport: bool) -> std::io::Result<std::net::TcpListener> {
    let v4 = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), addr.port());
    let sock = match Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)) {
        Err(e) if without_ipv6(addr, &e) => return bind_one(v4, reuseport),
        s => s?,
    };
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
        Err(e) if without_ipv6(addr, &e) => return bind_one(v4, reuseport),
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

/// A connection that says nothing for this long is asked whether it is still there.
pub const PROBE_AFTER: Duration = Duration::from_secs(60);
pub const PROBE_EVERY: Duration = Duration::from_secs(15);
/// How many times without an answer. So a client that lost its network without a word is
/// gone after two minutes. For one that is there it also keeps routers from forgetting a
/// quiet WebSocket.
pub const PROBES: u32 = 4;

pub fn keep_alive<S: std::os::fd::AsFd>(s: &S) {
    let k = socket2::TcpKeepalive::new()
        .with_time(PROBE_AFTER)
        .with_interval(PROBE_EVERY)
        .with_retries(PROBES);
    let _ = socket2::SockRef::from(s).set_tcp_keepalive(&k);
}

/// Linux hands all of it on from the listener, so there is nothing to do for a connection.
/// Others, macOS for one, hand on only that it is wanted, and not when.
pub fn accepted<S: std::os::fd::AsFd>(_s: &S) {
    #[cfg(not(target_os = "linux"))]
    keep_alive(_s);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn accepted_connections_notice_a_client_that_vanished() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        keep_alive(&l);
        let _c = tokio::net::TcpStream::connect(l.local_addr().unwrap())
            .await
            .unwrap();
        let (s, _) = l.accept().await.unwrap();
        accepted(&s);
        let s = socket2::SockRef::from(&s);
        assert!(s.keepalive().unwrap());
        assert_eq!(s.tcp_keepalive_time().unwrap(), PROBE_AFTER);
        assert_eq!(s.tcp_keepalive_interval().unwrap(), PROBE_EVERY);
        assert_eq!(s.tcp_keepalive_retries().unwrap(), PROBES);
    }
}
