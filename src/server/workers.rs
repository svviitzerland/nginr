//! Thread-per-core workers, the nginx process model inside one process.
//!
//! Each worker is an OS thread running its own single-threaded tokio runtime. It accepts on
//! its own listening socket (SO_REUSEPORT on Linux, so the kernel spreads connections) and
//! serves those connections start to finish. Nothing on the request path crosses cores: no
//! work stealing, no cross-thread wakeups, and per-thread caches need no locks. Admin, ACME
//! and health checks run on a separate small control runtime.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use tokio::runtime::Handle;

static WANTED: AtomicUsize = AtomicUsize::new(0);
static AFFINITY: AtomicBool = AtomicBool::new(true);
static PINNED: AtomicBool = AtomicBool::new(false);
static POOL: OnceLock<Vec<Handle>> = OnceLock::new();

/// Set the worker count before the pool starts (0 means one per CPU).
pub fn configure(n: usize) {
    WANTED.store(n, Ordering::Relaxed);
}

/// Allow or forbid CPU pinning (`cpu_affinity off`). Call before the pool starts.
pub fn set_affinity(on: bool) {
    AFFINITY.store(on, Ordering::Relaxed);
}

/// True when worker `i` is pinned to CPU `i` for every worker. Listeners then steer each
/// new connection to the worker on the CPU that received it.
pub fn pinned() -> bool {
    handles();
    PINNED.load(Ordering::Relaxed)
}

/// The worker on the CPU where the packets of `s` arrive, if that is not the calling one.
#[cfg(target_os = "linux")]
pub fn receiving(s: &impl std::os::fd::AsRawFd) -> Option<&'static Handle> {
    if !PINNED.load(Ordering::Relaxed) || UNEVEN.load(Ordering::Relaxed) {
        return None;
    }
    let mut cpu: libc::c_int = -1;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes into `cpu`, on a live fd.
    let (r, here) = unsafe {
        let r = libc::getsockopt(
            s.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_INCOMING_CPU,
            &mut cpu as *mut _ as *mut libc::c_void,
            &mut len,
        );
        (r, libc::sched_getcpu())
    };
    if r != 0 || cpu < 0 || cpu == here {
        return None;
    }
    handles().get(cpu as usize)
}

/// Pin the calling thread to one CPU.
#[cfg(target_os = "linux")]
fn pin(cpu: usize) -> bool {
    // SAFETY: cpu_set_t is plain data, and the set passed to the kernel is fully
    // initialised and lives on this stack frame for the whole call.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) == 0
    }
}

/// Whether this process may run on exactly CPUs 0..n.
#[cfg(target_os = "linux")]
fn owns_cpus(n: usize) -> bool {
    // SAFETY: the kernel fills the zeroed set, which lives on this stack frame.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
            return false;
        }
        libc::CPU_COUNT(&set) as usize == n && (0..n).all(|c| libc::CPU_ISSET(c, &set))
    }
}

#[repr(align(128))]
struct Slot(AtomicU64);
static ACCEPTS: OnceLock<Vec<Slot>> = OnceLock::new();
static UNEVEN: AtomicBool = AtomicBool::new(false);

/// Count a connection accepted by worker `i`. Returns true once connection steering has
/// to be switched off because it starves some workers. That happens when the network
/// card delivers packets to fewer CPUs than there are workers.
pub fn accepted(i: usize) -> bool {
    if UNEVEN.load(Ordering::Relaxed) {
        return true;
    }
    let slots = ACCEPTS.get_or_init(|| (0..count()).map(|_| Slot(AtomicU64::new(0))).collect());
    let Some(slot) = slots.get(i) else {
        return false;
    };
    let mine = slot.0.fetch_add(1, Ordering::Relaxed) + 1;
    if mine % 64 != 0 {
        return false;
    }
    let n = slots.len() as u64;
    let total: u64 = slots.iter().map(|s| s.0.load(Ordering::Relaxed)).sum();
    let least = slots
        .iter()
        .map(|s| s.0.load(Ordering::Relaxed))
        .min()
        .unwrap_or(0);
    // some worker gets under a quarter of its fair share
    if total >= 64 * n && least * 4 * n < total {
        UNEVEN.store(true, Ordering::Relaxed);
        tracing::info!("connections arrive on few CPUs, spreading them over all workers");
        return true;
    }
    false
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
        // One worker per CPU, each on its own: pin them, so a connection's packets, its
        // socket and its worker stay on one core.
        #[cfg(target_os = "linux")]
        let pin_all = AFFINITY.load(Ordering::Relaxed) && n > 1 && owns_cpus(n);
        #[cfg(not(target_os = "linux"))]
        let pin_all = false;
        let handles: Vec<Handle> = (0..n).map(|i| spawn_worker(i, pin_all)).collect();
        PINNED.store(pin_all, Ordering::Relaxed);
        handles
    })
}

fn spawn_worker(i: usize, pin_cpu: bool) -> Handle {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name(format!("nginr-w{i}"))
        .spawn(move || {
            #[cfg(target_os = "linux")]
            if pin_cpu && !pin(i) {
                tracing::warn!(worker = i, "could not pin worker to its CPU");
            }
            #[cfg(not(target_os = "linux"))]
            let _ = pin_cpu;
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
