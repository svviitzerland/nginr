use std::sync::atomic::{AtomicU32, Ordering};

/// A process that starts has all open files for a moment, also the ports being tried in
/// `free_port`. So only one of the two happens at a time.
static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[allow(dead_code)]
pub trait Start {
    fn start(&mut self) -> std::process::Child;
    /// Like `output`.
    fn run(&mut self) -> std::process::Output;
}

/// To start a program in another way than with `Start`.
#[allow(dead_code)]
pub fn alone<T>(start: impl FnOnce() -> T) -> T {
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    start()
}

impl Start for std::process::Command {
    fn start(&mut self) -> std::process::Child {
        alone(|| self.spawn()).unwrap()
    }

    fn run(&mut self) -> std::process::Output {
        use std::process::Stdio;
        self.stdin(Stdio::null());
        self.stdout(Stdio::piped()).stderr(Stdio::piped());
        self.start().wait_with_output().unwrap()
    }
}

/// A port nobody else gets. Asking the system for one and closing it again is not enough:
/// tests run side by side, it may hand the same port out twice, and with SO_REUSEPORT two
/// servers can then share it without an error. These ports lie below the range the system
/// picks from, and every test process has its own part of them.
pub fn free_port() -> u16 {
    more_files();
    let _alone = ALONE.lock().unwrap_or_else(|e| e.into_inner());
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // a machine without IPv6 has only one address to check
    let v6 = std::net::TcpListener::bind(("::1", 0)).is_ok();
    for _ in 0..100 {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = (10_000 + (std::process::id() % 50) * 400 + n % 400) as u16;
        if (!v6 || std::net::TcpListener::bind(("::", port)).is_ok())
            && std::net::TcpListener::bind(("127.0.0.1", port)).is_ok()
        {
            return port;
        }
    }
    panic!("no free port");
}

/// macOS starts with 256 open files, which the servers of one test process together can
/// reach. Then connections break off without a word.
fn more_files() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        // SAFETY: both calls get a valid pointer to a struct on this stack frame.
        unsafe {
            let mut l: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && l.rlim_cur < 10_240 {
                l.rlim_cur = l.rlim_max.min(10_240);
                libc::setrlimit(libc::RLIMIT_NOFILE, &l);
            }
        }
    });
}

/// The nginr program, for a process of its own. macOS can not open a socket and mark it as
/// private in one step, so a process started in between would keep the ports of the tests
/// that run at the same time.
#[allow(dead_code)]
pub fn nginr() -> std::process::Command {
    use std::os::unix::process::CommandExt;
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_nginr"));
    // SAFETY: fcntl may be called between fork and exec, and a number that is not open is
    // only an error.
    unsafe {
        c.pre_exec(|| {
            for fd in 3..1024 {
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
            Ok(())
        });
    }
    c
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
