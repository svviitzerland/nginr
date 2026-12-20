//! Access logs: formatted on the request path, written by a background task through a
//! bounded channel (never blocks a worker on disk I/O — like nginx's buffered logs).

use crate::config::parser::Node;
use serde::Serialize;
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Format {
    Json,
    Common,
    Console,
}

pub struct AccessLog {
    tx: SyncSender<String>,
    format: Format,
    dropped: AtomicU64,
}

#[derive(Serialize)]
pub struct Record<'a> {
    pub ts: f64,
    pub remote_ip: String,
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
    pub request_id: String,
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
        let (tx, rx) = sync_channel::<String>(16 * 1024);
        std::thread::Builder::new()
            .name("nginr-log".into())
            .spawn(move || {
                loop {
                    match rx.recv_timeout(std::time::Duration::from_millis(500)) {
                        Ok(line) => {
                            let _ = sink.write_all(line.as_bytes());
                            // drain whatever else is queued, then flush once
                            while let Ok(l) = rx.try_recv() {
                                let _ = sink.write_all(l.as_bytes());
                            }
                            let _ = sink.flush();
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                            let _ = sink.flush();
                        }
                        Err(_) => break,
                    }
                }
                let _ = sink.flush();
            })
            .map_err(|e| e.to_string())?;
        Ok(AccessLog {
            tx,
            format,
            dropped: AtomicU64::new(0),
        })
    }

    pub fn write(&self, r: &Record) {
        let line = match self.format {
            Format::Json => {
                let mut s = serde_json::to_string(r).unwrap_or_default();
                s.push('\n');
                s
            }
            Format::Common => {
                let t = httpdate::fmt_http_date(std::time::SystemTime::now());
                format!(
                    "{} - {} [{}] \"{} {} {}\" {} {} \"{}\" \"{}\"\n",
                    r.remote_ip,
                    r.user.unwrap_or("-"),
                    t,
                    r.method,
                    r.uri,
                    r.proto,
                    r.status,
                    r.size.map(|s| s.to_string()).unwrap_or_else(|| "-".into()),
                    r.referer,
                    r.user_agent
                )
            }
            Format::Console => format!(
                "{} {} {}{} {} {:.2}ms{}\n",
                r.remote_ip,
                r.method,
                r.host,
                r.uri,
                r.status,
                r.duration_ms,
                r.upstream.map(|u| format!(" → {u}")).unwrap_or_default()
            ),
        };
        if let Err(TrySendError::Full(_)) = self.tx.try_send(line) {
            // never block the request path on a slow disk
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}
