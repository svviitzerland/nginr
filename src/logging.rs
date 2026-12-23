//! Access logs: formatted on the request path, written by a background task through a
//! bounded channel (never blocks a worker on disk I/O — like nginx's buffered logs).

use crate::config::parser::Node;
use parking_lot::Mutex;
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Lines wait here at most this long before they reach the sink.
const FLUSH_EVERY: Duration = Duration::from_millis(100);
/// A worker's pending lines beyond this are dropped: the disk is not keeping up.
const MAX_PENDING: usize = 4 * 1024 * 1024;
/// A worker whose pending lines pass this wakes the writer without waiting for its next
/// round, so a busy worker is emptied long before it is full.
const WAKE_AT: usize = 512 * 1024;
/// One buffer per worker thread, so appending a line takes a lock nobody else wants.
const SHARDS: usize = 64;

static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);
thread_local! {
    static SHARD: Cell<usize> = const { Cell::new(usize::MAX) };
    static LINE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn shard() -> usize {
    SHARD.with(|s| {
        if s.get() == usize::MAX {
            s.set(NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % SHARDS);
        }
        s.get()
    })
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Format {
    Json,
    Common,
    Console,
}

struct Inner {
    shards: Box<[Mutex<Vec<u8>>]>,
    stop: AtomicBool,
    dropped: AtomicU64,
    writer: std::sync::OnceLock<std::thread::Thread>,
}

impl Inner {
    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.writer.get() {
            t.unpark();
        }
    }
}

pub struct AccessLog {
    inner: Arc<Inner>,
    format: Format,
}

/// Writer threads that have not finished, and the logs they serve. A writer outlives its
/// log just long enough to write what is pending.
static WRITERS: AtomicUsize = AtomicUsize::new(0);
static LOGS: Mutex<Vec<std::sync::Weak<Inner>>> = Mutex::new(Vec::new());

/// Counts a writer thread as finished when it ends, however it ends.
struct Running;

impl Drop for Running {
    fn drop(&mut self) {
        WRITERS.fetch_sub(1, Ordering::Release);
    }
}

/// Write out every access log and wait for the writers, at most `max`. Called once when
/// the process is about to exit. A sink that does not drain is given up on.
pub fn drain(max: Duration) {
    for l in LOGS.lock().drain(..) {
        if let Some(l) = l.upgrade() {
            l.stop();
        }
    }
    let until = std::time::Instant::now() + max;
    while WRITERS.load(Ordering::Acquire) > 0 && std::time::Instant::now() < until {
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// A buffer this long unused gives its memory back (in flush periods).
const IDLE_ROUNDS: u8 = 20;

#[derive(Serialize)]
pub struct Record<'a> {
    pub ts: f64,
    /// The peer of the connection.
    pub remote_ip: IpAddr,
    /// The client a trusted proxy reported, when that is someone else.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_ip: Option<IpAddr>,
    pub method: &'a str,
    pub host: &'a str,
    pub uri: &'a str,
    pub proto: &'a str,
    pub status: u16,
    pub size: Option<u64>,
    pub duration_ms: f64,
    pub user_agent: &'a str,
    pub referer: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upstream: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<&'a str>,
    pub request_id: RequestId,
}

/// A request id, written as 16 hex digits without allocating.
pub struct RequestId(pub u64);

impl Serialize for RequestId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut b = [0u8; 16];
        for (i, c) in b.iter_mut().enumerate() {
            *c = HEX[((self.0 >> (60 - 4 * i)) & 15) as usize];
        }
        s.serialize_str(std::str::from_utf8(&b).unwrap_or(""))
    }
}

impl AccessLog {
    pub fn build(n: &Node) -> Result<AccessLog, String> {
        let mut output = "stdout".to_string();
        let mut path = None;
        let mut format = Format::Json;
        for c in n.children() {
            match c.name.as_str() {
                "output" => {
                    output = c.args.first().cloned().unwrap_or_else(|| "stdout".into());
                    if output == "file" {
                        path = Some(
                            c.args
                                .get(1)
                                .cloned()
                                .ok_or_else(|| format!("{}: output file needs a path", c.loc()))?,
                        );
                    }
                }
                "format" => {
                    format = match c.args.first().map(String::as_str) {
                        Some("json") | None => Format::Json,
                        Some("common") | Some("combined") | Some("clf") => Format::Common,
                        Some("console") => Format::Console,
                        Some(o) => return Err(format!("{}: unknown log format '{o}'", c.loc())),
                    }
                }
                "level" => {}
                o => return Err(format!("{}: unknown log option '{o}'", c.loc())),
            }
        }
        let mut sink: Box<dyn Write + Send> = match (output.as_str(), &path) {
            ("stdout", _) => Box::new(std::io::stdout()),
            ("stderr", _) => Box::new(std::io::stderr()),
            ("discard", _) => Box::new(std::io::sink()),
            ("file", Some(p)) => {
                if let Some(parent) = std::path::Path::new(p).parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                let f = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .map_err(|e| format!("{}: opening log {p}: {e}", n.loc()))?;
                Box::new(std::io::BufWriter::with_capacity(64 * 1024, f))
            }
            (o, _) => return Err(format!("{}: unknown log output '{o}'", n.loc())),
        };
        let inner = Arc::new(Inner {
            shards: (0..SHARDS).map(|_| Mutex::new(Vec::new())).collect(),
            stop: AtomicBool::new(false),
            dropped: AtomicU64::new(0),
            writer: std::sync::OnceLock::new(),
        });
        let shared = inner.clone();
        WRITERS.fetch_add(1, Ordering::Release);
        let running = Running;
        let writer = std::thread::Builder::new()
            .name("nginr-log".into())
            .spawn(move || {
                let _running = running;
                let mut batch = Vec::new();
                // how many rounds each buffer has gone unused
                let mut quiet = [0u8; SHARDS];
                let mut batch_quiet = 0u8;
                loop {
                    let stop = shared.stop.load(Ordering::Acquire);
                    let mut wrote = false;
                    for (shard, quiet) in shared.shards.iter().zip(quiet.iter_mut()) {
                        {
                            let mut pending = shard.lock();
                            if pending.is_empty() {
                                // after a burst a buffer can be megabytes: let it go
                                // once the worker has been quiet for a while
                                if pending.capacity() > 0 {
                                    *quiet += 1;
                                    if *quiet >= IDLE_ROUNDS {
                                        *pending = Vec::new();
                                        *quiet = 0;
                                    }
                                }
                                continue;
                            }
                            *quiet = 0;
                            // take the lines and leave the worker an empty buffer
                            std::mem::swap(&mut *pending, &mut batch);
                        }
                        let _ = sink.write_all(&batch);
                        batch.clear();
                        wrote = true;
                    }
                    if wrote {
                        let _ = sink.flush();
                        batch_quiet = 0;
                    } else if batch.capacity() > 0 {
                        batch_quiet += 1;
                        if batch_quiet >= IDLE_ROUNDS {
                            batch = Vec::new();
                            batch_quiet = 0;
                        }
                    }
                    if stop {
                        break;
                    }
                    std::thread::park_timeout(FLUSH_EVERY);
                }
            })
            .map_err(|e| e.to_string())?;
        let _ = inner.writer.set(writer.thread().clone());
        // a stop that raced with the line above still reaches the thread
        if inner.stop.load(Ordering::Acquire) {
            writer.thread().unpark();
        }
        let mut logs = LOGS.lock();
        logs.retain(|l| l.strong_count() > 0);
        logs.push(Arc::downgrade(&inner));
        Ok(AccessLog { inner, format })
    }

    /// Queue one finished line. Never blocks on the disk.
    fn push(&self, line: &[u8]) {
        let mut pending = self.inner.shards[shard()].lock();
        if pending.len() + line.len() > MAX_PENDING {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let before = pending.len();
        pending.extend_from_slice(line);
        if before < WAKE_AT && pending.len() >= WAKE_AT {
            drop(pending);
            if let Some(t) = self.inner.writer.get() {
                t.unpark();
            }
        }
    }

    pub fn write(&self, r: &Record) {
        LINE.with(|l| {
            let mut line = l.borrow_mut();
            line.clear();
            self.format(r, &mut line);
            self.push(&line);
        });
    }

    fn format(&self, r: &Record, out: &mut Vec<u8>) {
        match self.format {
            Format::Json => {
                let _ = serde_json::to_writer(&mut *out, r);
                out.push(b'\n');
            }
            Format::Common => {
                let t = httpdate::fmt_http_date(std::time::SystemTime::now());
                let _ = write!(
                    out,
                    "{} - {} [{}] \"{} {} {}\" {} ",
                    r.client_ip.unwrap_or(r.remote_ip),
                    Quoted(r.user.unwrap_or("-")),
                    t,
                    r.method,
                    Quoted(r.uri),
                    r.proto,
                    r.status,
                );
                let _ = match r.size {
                    Some(n) => write!(out, "{n}"),
                    None => write!(out, "-"),
                };
                let _ = writeln!(
                    out,
                    " \"{}\" \"{}\"",
                    Quoted(r.referer),
                    Quoted(r.user_agent)
                );
            }
            Format::Console => {
                let _ = write!(
                    out,
                    "{} {} {}{} {} {:.2}ms",
                    r.client_ip.unwrap_or(r.remote_ip),
                    r.method,
                    r.host,
                    r.uri,
                    r.status,
                    r.duration_ms,
                );
                if let Some(u) = r.upstream {
                    let _ = write!(out, " → {u}");
                }
                out.push(b'\n');
            }
        }
    }
}

/// Text of a client inside quotes, escaped the way nginx does it.
struct Quoted<'a>(&'a str);

impl std::fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        for c in self.0.chars() {
            match c {
                '"' | '\\' | '\0'..='\x1f' | '\x7f' => write!(f, "\\x{:02X}", c as u32)?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        // The writer writes what is pending and then ends on its own. Nothing waits for
        // it here: this can run on a worker thread (a reload drops the old
        // configuration there), and a sink that stopped draining must not stop requests.
        self.inner.stop();
    }
}
