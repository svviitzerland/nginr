//! Access logs: formatted on the request path, written by a background task through a
//! bounded channel (never blocks a worker on disk I/O — like nginx's buffered logs).

use crate::config::parser::Node;
use parking_lot::Mutex;
use serde::Serialize;
use std::cell::{Cell, RefCell};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Rounds after which a sink is flushed even if it got nothing, to clean up its old files.
const FLUSH_IDLE: u32 = 600;
const SWEEP_EVERY: Duration = Duration::from_secs(60);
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

/// The configuration is only looked at. A log made now would belong to whoever looks, root for
/// example, and the server could not write to it later.
pub static CHECKING: AtomicBool = AtomicBool::new(false);

fn could_open(p: &Path) -> std::io::Result<()> {
    match std::fs::OpenOptions::new().append(true).open(p) {
        // it and its folder are made at the start
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        r => r.map(|_| ()),
    }
}

pub struct AccessLog {
    inner: Arc<Inner>,
    format: Format,
    /// Lines with a lower status are left out, see `level`.
    from: u16,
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
    /// With `tracing`, the trace this request belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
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

/// `output file <path> { roll_size 100MiB  roll_keep 10  roll_keep_for 90d }`
#[derive(Clone, Copy)]
struct Roll {
    size: u64,
    keep: usize,
    keep_for: Option<Duration>,
}

impl Roll {
    fn parse(n: &Node) -> Result<Option<Roll>, String> {
        let mut r = Roll {
            size: 100 << 20,
            keep: 10,
            keep_for: None,
        };
        let mut on = false;
        for c in n.children() {
            match c.name.as_str() {
                "roll_size" => {
                    r.size = c
                        .args
                        .first()
                        .and_then(|v| crate::util::parse_size(v))
                        .filter(|s| *s > 0)
                        .ok_or_else(|| format!("{}: roll_size needs a size", c.loc()))?
                }
                "roll_keep" => r.keep = c.number()?,
                "roll_keep_for" => r.keep_for = Some(c.duration()?),
                "roll_disabled" => return Ok(None),
                // old files are never compressed, and are numbered instead of dated
                "roll_uncompressed" | "roll_local_time" => {}
                o => return Err(format!("{}: unknown log file option '{o}'", c.loc())),
            }
            on = true;
        }
        Ok(on.then_some(r))
    }
}

/// A log file. Sites that name the same path share it, and so do the old and the new
/// configuration during a reload: only one of them may move it out of the way.
struct LogFile {
    path: PathBuf,
    file: std::fs::File,
    /// The mode of the folder it is in.
    folder: Option<u32>,
    size: u64,
    looked: Instant,
    /// When old files were last looked for.
    swept: Option<Instant>,
    /// The path leads elsewhere and could not be opened again: what is there is not ours.
    lost: bool,
    /// The last lines could not be written.
    failing: bool,
}

static FILES: Mutex<Vec<(PathBuf, std::sync::Weak<Mutex<LogFile>>)>> = Mutex::new(Vec::new());

impl LogFile {
    fn open(path: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
    }

    /// The sink for a path. How to roll belongs to the sink and not to the file: a new
    /// configuration that is turned down in the end must not have changed it, and the file
    /// may be locked by a write that waits for a slow reader.
    fn shared(path: &Path, roll: Option<Roll>) -> std::io::Result<FileSink> {
        use std::os::unix::fs::MetadataExt;
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let file = LogFile::open(path)?;
        // two ways to write one path are still one file
        let path = path.canonicalize().unwrap_or_else(|_| path.into());
        // a pipe or a terminal, such as /dev/stdout, can not be moved away
        let roll = roll.filter(|_| file.metadata().is_ok_and(|m| m.is_file()));
        let mut files = FILES.lock();
        files.retain(|(_, f)| f.strong_count() > 0);
        if let Some(f) = files
            .iter()
            .find(|(p, _)| *p == path)
            .and_then(|(_, f)| f.upgrade())
        {
            return Ok(FileSink { file: f, roll });
        }
        let f = Arc::new(Mutex::new(LogFile {
            size: file.metadata()?.len(),
            folder: path.parent().and_then(|d| Some(d.metadata().ok()?.mode())),
            path: path.clone(),
            file,
            looked: Instant::now(),
            swept: None,
            lost: false,
            failing: false,
        }));
        files.push((path, Arc::downgrade(&f)));
        Ok(FileSink { file: f, roll })
    }

    fn numbered(&self, n: usize) -> PathBuf {
        let mut p = self.path.clone().into_os_string();
        p.push(format!(".{n}"));
        p.into()
    }

    /// How many old files there are. Only an unbroken row is ours: `access.log.20260131` is
    /// somebody else's.
    fn have(&self) -> usize {
        (1..).take_while(|n| self.numbered(*n).exists()).count()
    }

    /// Remove the old files that are past `roll_keep_for`, the oldest first.
    fn sweep(&mut self, roll: Roll) -> std::io::Result<()> {
        let Some(max) = roll.keep_for else {
            return Ok(());
        };
        self.swept = Some(Instant::now());
        for n in (1..=self.have()).rev() {
            let p = self.numbered(n);
            let age = p.metadata()?.modified().map(|t| t.elapsed());
            if !matches!(age, Ok(Ok(a)) if a > max) {
                break;
            }
            std::fs::remove_file(p)?;
        }
        Ok(())
    }

    /// Open the path again. A file that is not there gets the owner and the mode of the one
    /// before it: who could not read that one can not read this one.
    fn again(&self) -> std::io::Result<std::fs::File> {
        use std::os::unix::fs::{
            DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt, fchown,
        };
        let old = self.file.metadata()?;
        let mode = old.mode() & 0o777;
        if let Some(d) = self.path.parent().filter(|d| !d.exists()) {
            let mut new = std::fs::DirBuilder::new();
            if let Some(m) = self.folder {
                new.mode(m & 0o777);
            }
            let _ = new.recursive(true).create(d);
        }
        let made = std::fs::OpenOptions::new()
            .create_new(true)
            .append(true)
            .mode(mode)
            .open(&self.path);
        match made {
            Ok(f) => {
                // only root can give a file away
                let _ = fchown(&f, Some(old.uid()), Some(old.gid()));
                let _ = f.set_permissions(std::fs::Permissions::from_mode(mode));
                Ok(f)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => LogFile::open(&self.path),
            Err(e) => Err(e),
        }
    }

    /// `access.log` becomes `access.log.1`, `.1` becomes `.2`, and what is too old goes.
    fn turn_over(&mut self, roll: Roll) -> std::io::Result<()> {
        let have = self.have();
        // more than one, when `roll_keep` was larger before
        for n in roll.keep.max(1)..=have {
            std::fs::remove_file(self.numbered(n))?;
        }
        if roll.keep == 0 {
            self.file.set_len(0)?;
        } else {
            for n in (1..roll.keep.min(have + 1)).rev() {
                std::fs::rename(self.numbered(n), self.numbered(n + 1))?;
            }
            std::fs::rename(&self.path, self.numbered(1))?;
            // if this fails, the lines go on into `.1`
            self.file = self.again()?;
        }
        self.size = 0;
        self.sweep(roll)
    }

    fn write(&mut self, lines: &[u8], roll: Option<Roll>) -> std::io::Result<()> {
        // `logrotate` and people move the file away or empty it: go on with a new one,
        // no signal needed
        if self.looked.elapsed() >= Duration::from_secs(1) {
            use std::os::unix::fs::MetadataExt;
            self.looked = Instant::now();
            let ours = self.file.metadata()?;
            match std::fs::metadata(&self.path) {
                Ok(m) if (m.dev(), m.ino()) == (ours.dev(), ours.ino()) => {
                    self.size = m.len();
                    self.lost = false;
                }
                _ => match self.again() {
                    Ok(f) => {
                        self.size = f.metadata().map_or(0, |m| m.len());
                        self.file = f;
                        self.lost = false;
                    }
                    // the file we have still takes lines, and in a second we try again
                    Err(e) => {
                        if !self.lost {
                            tracing::warn!("opening {} again: {e}", self.path.display());
                        }
                        self.lost = true;
                    }
                },
            }
        }
        if let Some(roll) = roll
            && !self.lost
            && !self.failing
            && self.size > 0
            && self.size + lines.len() as u64 > roll.size
            && let Err(e) = self.turn_over(roll)
        {
            tracing::warn!("rolling {}: {e}", self.path.display());
            // not again for every batch
            self.size = 0;
        }
        let r = self.file.write_all(lines);
        match &r {
            Ok(()) => {
                self.size += lines.len() as u64;
                if std::mem::take(&mut self.failing) {
                    tracing::info!("{} takes lines again", self.path.display());
                }
            }
            Err(e) if !std::mem::replace(&mut self.failing, true) => {
                tracing::error!("lines for {} are lost: {e}", self.path.display());
            }
            Err(_) => {}
        }
        r
    }
}

struct FileSink {
    file: Arc<Mutex<LogFile>>,
    roll: Option<Roll>,
}

impl Write for FileSink {
    fn write(&mut self, lines: &[u8]) -> std::io::Result<usize> {
        self.file
            .lock()
            .write(lines, self.roll)
            .map(|()| lines.len())
    }
    /// Also called while nothing is written, see `FLUSH_IDLE`.
    fn flush(&mut self) -> std::io::Result<()> {
        if let Some(roll) = self.roll.filter(|r| r.keep_for.is_some()) {
            let mut f = self.file.lock();
            if f.swept.is_none_or(|t| t.elapsed() >= SWEEP_EVERY) {
                f.sweep(roll)?;
            }
        }
        Ok(())
    }
}

impl AccessLog {
    pub fn build(n: &Node) -> Result<AccessLog, String> {
        let mut output = "stdout".to_string();
        let mut path = None;
        let mut format = Format::Json;
        let mut roll = None;
        let mut from = 0;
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
                        roll = Roll::parse(c)?;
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
                "level" => {
                    let l = c.args.first().map(|l| l.to_ascii_lowercase());
                    from = match l.as_deref() {
                        Some("debug" | "info") => 0,
                        // as in Caddy: a failure of the server is an error, all else is not
                        Some("warn" | "error") => 500,
                        _ => {
                            return Err(format!(
                                "{}: level is debug, info, warn or error",
                                c.loc()
                            ));
                        }
                    }
                }
                o => return Err(format!("{}: unknown log option '{o}'", c.loc())),
            }
        }
        let mut sink: Box<dyn Write + Send> = match (output.as_str(), &path) {
            ("stdout", _) => Box::new(std::io::stdout()),
            ("stderr", _) => Box::new(std::io::stderr()),
            ("discard", _) => Box::new(std::io::sink()),
            ("file", Some(p)) if CHECKING.load(Ordering::Relaxed) => {
                could_open(Path::new(p)).map_err(|e| format!("{}: log {p}: {e}", n.loc()))?;
                Box::new(std::io::sink())
            }
            ("file", Some(p)) => {
                let f = LogFile::shared(Path::new(p), roll)
                    .map_err(|e| format!("{}: opening log {p}: {e}", n.loc()))?;
                Box::new(f)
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
                let mut since_flush = 0u32;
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
                    }
                    since_flush += 1;
                    if since_flush >= FLUSH_IDLE {
                        since_flush = 0;
                        let _ = sink.flush();
                    }
                    if !wrote && batch.capacity() > 0 {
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
        Ok(AccessLog {
            inner,
            format,
            from,
        })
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
        if r.status < self.from {
            return;
        }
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
                // `25/Dec/2026:16:50:00 +0000`, what readers of these logs expect
                let t = httpdate::fmt_http_date(std::time::SystemTime::now());
                let t = format!(
                    "{}/{}/{}:{} +0000",
                    &t[5..7],
                    &t[8..11],
                    &t[12..16],
                    &t[17..25]
                );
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

#[cfg(test)]
mod tests {
    use super::*;

    fn node(s: &str) -> Node {
        crate::config::parser::parse_str(&format!("{{\n{s}}}\n"), "t", Path::new("."))
            .unwrap()
            .global
            .remove(0)
    }

    /// A disk without room must not cost the lines that are already there.
    #[test]
    fn lines_that_can_not_be_written_roll_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.log");
        let roll = Roll {
            size: 10,
            keep: 2,
            keep_for: None,
        };
        let mut a = LogFile::shared(&p, Some(roll)).unwrap();
        a.write_all(b"one 111\n").unwrap();
        // a handle that only reads refuses every line, as a full disk does
        let good = std::mem::replace(&mut a.file.lock().file, std::fs::File::open(&p).unwrap());
        a.file.lock().failing = true;
        for _ in 0..5 {
            assert!(a.write_all(b"two 222\n").is_err());
        }
        assert!(!dir.path().join("a.log.1").exists());
        assert_eq!(a.file.lock().size, 8);
        a.file.lock().file = good;
        a.write_all(b"3\n").unwrap();
        assert!(!a.file.lock().failing);
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "one 111\n3\n");
    }

    #[test]
    fn files_roll_and_come_back() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.log");
        let roll = Roll {
            size: 10,
            keep: 2,
            keep_for: None,
        };
        let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap_or_default();
        let mut a = LogFile::shared(&p, None).unwrap();
        // the same file by another name, as after a reload
        let mut b = LogFile::shared(&dir.path().join("./a.log"), Some(roll)).unwrap();
        assert!(Arc::ptr_eq(&a.file, &b.file));
        for l in ["one 111\n", "two 222\n", "three 3\n", "four 44\n"] {
            b.write_all(l.as_bytes()).unwrap();
        }
        assert_eq!(read("a.log"), "four 44\n");
        assert_eq!(read("a.log.1"), "three 3\n");
        assert_eq!(read("a.log.2"), "two 222\n");
        assert!(!dir.path().join("a.log.3").exists());
        // moved away by someone else
        std::fs::rename(&p, dir.path().join("moved")).unwrap();
        a.file.lock().looked = Instant::now() - Duration::from_secs(5);
        a.write_all(b"five\n").unwrap();
        assert_eq!(read("a.log"), "five\n");
        assert_eq!(read("moved"), "four 44\n");
        // whoever could not read the old file can not read the new one
        use std::os::unix::fs::PermissionsExt;
        let mode = |n: &str| dir.path().join(n).metadata().unwrap().permissions().mode() & 0o777;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        // a config that was turned down has its own idea of rolling, and nobody asks it
        let _no = LogFile::shared(&p, Some(Roll { keep: 0, ..roll })).unwrap();
        b.write_all(b"six 666\n").unwrap();
        assert_eq!(read("a.log.1"), "five\n");
        assert_eq!((mode("a.log"), mode("a.log.1")), (0o600, 0o600));
        // fewer files are kept than before. The dated one is not ours
        for n in ["a.log.3", "a.log.4", "a.log.20260131"] {
            std::fs::write(dir.path().join(n), "old").unwrap();
        }
        let mut c = LogFile::shared(&p, Some(Roll { keep: 1, ..roll })).unwrap();
        c.write_all(b"seven 7\n").unwrap();
        assert_eq!(read("a.log.1"), "six 666\n");
        for n in ["a.log.2", "a.log.3", "a.log.4"] {
            assert!(!dir.path().join(n).exists(), "{n}");
        }
        assert_eq!(read("a.log.20260131"), "old");
        // old files go without a write, and only when they are old enough
        let day = Duration::from_secs(86400);
        let keep_for = |d| {
            Some(Roll {
                keep_for: Some(d),
                ..roll
            })
        };
        let old = std::fs::File::open(dir.path().join("a.log.1")).unwrap();
        old.set_modified(std::time::SystemTime::now() - 3 * day)
            .unwrap();
        LogFile::shared(&p, keep_for(4 * day))
            .unwrap()
            .flush()
            .unwrap();
        assert!(dir.path().join("a.log.1").exists());
        a.file.lock().swept = None;
        LogFile::shared(&p, keep_for(2 * day))
            .unwrap()
            .flush()
            .unwrap();
        assert!(!dir.path().join("a.log.1").exists());
        // something else has the name now: the lines go to the file that is open
        std::fs::rename(&p, dir.path().join("away")).unwrap();
        std::fs::create_dir(&p).unwrap();
        a.file.lock().looked = Instant::now() - Duration::from_secs(5);
        c.write_all(b"eight 88\n").unwrap();
        c.write_all(b"nine 999\n").unwrap();
        assert_eq!(read("away"), "seven 7\neight 88\nnine 999\n");
    }

    #[test]
    fn roll_options() {
        let r = Roll::parse(&node("output file x {\n roll_size 5MiB\n roll_keep 3\n}\n"))
            .unwrap()
            .unwrap();
        assert_eq!((r.size, r.keep), (5 << 20, 3));
        assert!(Roll::parse(&node("output file x\n")).unwrap().is_none());
        assert!(Roll::parse(&node("output file x {\n rol_size 5MiB\n}\n")).is_err());
        assert!(Roll::parse(&node("output file x {\n roll_size nope\n}\n")).is_err());
    }
}
