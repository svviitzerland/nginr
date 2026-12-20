//! Access logs: formatted on the request path, written by a background task through a
//! bounded channel (never blocks a worker on disk I/O — like nginx's buffered logs).

use crate::config::parser::Node;
use parking_lot::Mutex;
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

/// Lines wait here at most this long before they reach the sink.
const FLUSH_EVERY: Duration = Duration::from_millis(100);
/// A worker's pending lines beyond this are dropped: the disk is not keeping up.
const MAX_PENDING: usize = 4 * 1024 * 1024;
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
}

pub struct AccessLog {
    inner: Arc<Inner>,
    format: Format,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

#[derive(Serialize)]
pub struct Record<'a> {
    pub ts: f64,
    pub remote_ip: &'a str,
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
        });
        let shared = inner.clone();
        let writer = std::thread::Builder::new()
            .name("nginr-log".into())
            .spawn(move || {
                let mut batch = Vec::new();
                loop {
                    let stop = shared.stop.load(Ordering::Acquire);
                    let mut wrote = false;
                    for shard in shared.shards.iter() {
                        {
                            let mut pending = shard.lock();
                            if pending.is_empty() {
                                continue;
                            }
                            // take the lines and leave the worker an empty buffer
                            std::mem::swap(&mut *pending, &mut batch);
                        }
                        let _ = sink.write_all(&batch);
                        batch.clear();
                        wrote = true;
                    }
                    if wrote {
                        let _ = sink.flush();
                    }
                    if stop {
                        break;
                    }
                    std::thread::park_timeout(FLUSH_EVERY);
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(AccessLog {
            inner,
            format,
            writer: Mutex::new(Some(writer)),
        })
    }

    /// Queue one finished line. Never blocks on the disk.
    fn push(&self, line: &[u8]) {
        let mut pending = self.inner.shards[shard()].lock();
        if pending.len() + line.len() > MAX_PENDING {
            self.inner.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        pending.extend_from_slice(line);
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
                    r.remote_ip,
                    r.user.unwrap_or("-"),
                    t,
                    r.method,
                    r.uri,
                    r.proto,
                    r.status,
                );
                let _ = match r.size {
                    Some(n) => write!(out, "{n}"),
                    None => write!(out, "-"),
                };
                let _ = writeln!(out, " \"{}\" \"{}\"", r.referer, r.user_agent);
            }
            Format::Console => {
                let _ = write!(
                    out,
                    "{} {} {}{} {} {:.2}ms",
                    r.remote_ip, r.method, r.host, r.uri, r.status, r.duration_ms,
                );
                if let Some(u) = r.upstream {
                    let _ = write!(out, " → {u}");
                }
                out.push(b'\n');
            }
        }
    }
}

impl Drop for AccessLog {
    fn drop(&mut self) {
        // write what is pending before the log goes away (reload, shutdown)
        self.inner.stop.store(true, Ordering::Release);
        if let Some(t) = self.writer.lock().take() {
            t.thread().unpark();
            let _ = t.join();
        }
    }
}
