//! Thread-per-core workers, the nginx process model inside one process.
//!
//! Each worker is an OS thread running its own single-threaded tokio runtime. It accepts on
//! its own listening socket (SO_REUSEPORT on Linux, so the kernel spreads connections) and
//! serves those connections start to finish. Nothing on the request path crosses cores: no
//! work stealing, no cross-thread wakeups, and per-thread caches need no locks. Admin, ACME
//! and health checks run on a separate small control runtime.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::runtime::Handle;

static WANTED: AtomicUsize = AtomicUsize::new(0);
static POOL: OnceLock<Vec<Handle>> = OnceLock::new();

/// Set the worker count before the pool starts (0 means one per CPU).
pub fn configure(n: usize) {
    WANTED.store(n, Ordering::Relaxed);
}

pub fn count() -> usize {
    handles().len()
}

pub fn handles() -> &'static [Handle] {
    POOL.get_or_init(|| {
        let mut n = WANTED.load(Ordering::Relaxed);
        if n == 0 {
            n = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1);
        }
        (0..n).map(spawn_worker).collect()
    })
}

fn spawn_worker(i: usize) -> Handle {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(format!("nginr-w{i}"))
        .spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                // timers are checked every tick; a short interval keeps idle wakeups cheap
                .event_interval(61)
                .build()
                .expect("building worker runtime");
            tx.send(rt.handle().clone()).expect("worker handle");
            rt.block_on(std::future::pending::<()>());
        })
        .expect("spawning worker thread");
    rx.recv().expect("worker start")
}
