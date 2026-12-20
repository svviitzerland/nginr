//! Static files on the fast lane: each file is kept per worker as ready-to-send header
//! bytes plus body, and so is every compressed variant. A hit is a hash lookup and a copy
//! into the write buffer. Compression runs once per file version, not once per request.

use super::Head;
use crate::http::handlers::encode::{self, Enc};
use crate::http::handlers::file_server;
use bytes::Bytes;
use std::cell::RefCell;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

/// Same limits as the full pipeline's open file cache.
const SMALL_FILE: u64 = 1024 * 1024;
const VALID: Duration = Duration::from_secs(1);
const MAX_ENTRIES: usize = 16 * 1024;
const MAX_BYTES: usize = 64 * 1024 * 1024;

static IDS: AtomicU64 = AtomicU64::new(1);

pub struct EncPlan {
    pub encs: Vec<Enc>,
    pub min_len: u64,
    pub level: Option<i32>,
}

pub struct FilesPlan {
    id: u64,
    root: PathBuf,
    index: Vec<String>,
    enc: Option<EncPlan>,
}

impl FilesPlan {
    pub fn new(root: PathBuf, index: Vec<String>, enc: Option<EncPlan>) -> FilesPlan {
        FilesPlan {
            id: IDS.fetch_add(1, Ordering::Relaxed),
            root,
            index,
            enc,
        }
    }
}

struct Variant {
    /// Entity headers that differ per encoding, each line CRLF-terminated.
    head: Box<[u8]>,
    body: Bytes,
}

struct Entry {
    checked: Instant,
    path: PathBuf,
    via_index: bool,
    size: u64,
    mtime: SystemTime,
    mtime_secs: u64,
    /// Strong validator, quotes included.
    etag: Box<[u8]>,
    /// Headers every response for this file carries, 304 included.
    common: Box<[u8]>,
    identity: Variant,
    compressible: bool,
    variants: [Option<Variant>; 3],
}

impl Entry {
    fn bytes(&self) -> usize {
        self.identity.body.len()
            + self
                .variants
                .iter()
                .flatten()
                .map(|v| v.body.len())
                .sum::<usize>()
    }
}

#[derive(Default)]
struct Cache {
    plans: HashMap<u64, HashMap<Box<[u8]>, Entry, ahash::RandomState>, ahash::RandomState>,
    bytes: usize,
}

thread_local! {
    static CACHE: RefCell<Cache> = RefCell::new(Cache::default());
}

/// Paths the fast lane resolves itself. Anything that needs decoding or normalising goes
/// to the full pipeline, which does both carefully.
fn clean(path: &[u8]) -> bool {
    let mut prev = 0u8;
    for &b in path {
        if b == b'%' || b == b'\\' || b == 0 || b >= 0x80 {
            return false;
        }
        if prev == b'/' && (b == b'/' || b == b'.') {
            return false;
        }
        prev = b;
    }
    true
}

fn load(plan: &FilesPlan, url_path: &str) -> Option<Entry> {
    let mut path = file_server::safe_join(&plan.root, url_path)?;
    let mut meta = std::fs::metadata(&path).ok()?;
    let mut via_index = false;
    if meta.is_dir() {
        if !url_path.ends_with('/') {
            return None;
        }
        let mut found = None;
        for idx in &plan.index {
            let p = path.join(idx);
            if let Ok(m) = std::fs::metadata(&p)
                && m.is_file()
            {
                found = Some((p, m));
                break;
            }
        }
        (path, meta) = found?;
        via_index = true;
    }
    if !meta.is_file() || meta.len() > SMALL_FILE {
        return None;
    }
    let size = meta.len();
    let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let body = Bytes::from(std::fs::read(&path).ok()?);
    if body.len() as u64 != size {
        return None;
    }
    let etag = file_server::etag_for(mtime, size, None);
    let ctype = file_server::content_type(&path);
    let compressible = plan.enc.as_ref().is_some_and(|e| {
        ctype.to_str().is_ok_and(|ct| {
            size >= e.min_len && encode::compressible(ct) && !ct.starts_with("text/event-stream")
        })
    });
    let mut common = Vec::with_capacity(160);
    common.extend_from_slice(b"Content-Type: ");
    common.extend_from_slice(ctype.as_bytes());
    common.extend_from_slice(b"\r\nLast-Modified: ");
    common.extend_from_slice(httpdate::fmt_http_date(mtime).as_bytes());
    common.extend_from_slice(b"\r\n");
    if compressible {
        common.extend_from_slice(b"Vary: Accept-Encoding\r\n");
    }
    let mut head = Vec::with_capacity(96);
    head.extend_from_slice(b"ETag: ");
    head.extend_from_slice(etag.as_bytes());
    head.extend_from_slice(b"\r\nAccept-Ranges: bytes\r\nContent-Length: ");
    head.extend_from_slice(size.to_string().as_bytes());
    head.extend_from_slice(b"\r\n");
    Some(Entry {
        checked: Instant::now(),
        path,
        via_index,
        size,
        mtime,
        mtime_secs: mtime
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        etag: etag.into_bytes().into_boxed_slice(),
        common: common.into_boxed_slice(),
        identity: Variant {
            head: head.into_boxed_slice(),
            body,
        },
        compressible,
        variants: [None, None, None],
    })
}

fn still_valid(e: &Entry) -> bool {
    if e.via_index {
        // a higher-priority index file may have appeared: resolve again
        return false;
    }
    std::fs::metadata(&e.path).is_ok_and(|m| {
        m.is_file()
            && m.len() == e.size
            && m.modified().unwrap_or(SystemTime::UNIX_EPOCH) == e.mtime
    })
}

fn slot(enc: Enc) -> usize {
    match enc {
        Enc::Zstd => 0,
        Enc::Br => 1,
        Enc::Gzip => 2,
    }
}

fn make_variant(e: &Entry, enc: Enc, level: Option<i32>) -> Option<Variant> {
    let body = Bytes::from(encode::compress_bytes(&e.identity.body, enc, level)?);
    let mut head = Vec::with_capacity(128);
    // the bytes differ from the identity form, so the validator is weak
    head.extend_from_slice(b"ETag: W/");
    head.extend_from_slice(&e.etag);
    head.extend_from_slice(b"\r\nContent-Encoding: ");
    head.extend_from_slice(enc.name().as_bytes());
    head.extend_from_slice(b"\r\nContent-Length: ");
    head.extend_from_slice(body.len().to_string().as_bytes());
    head.extend_from_slice(b"\r\n");
    Some(Variant {
        head: head.into_boxed_slice(),
        body,
    })
}

fn not_modified(e: &Entry, h: &Head) -> bool {
    if let Some(inm) = h.if_none_match {
        return inm.split(|b| *b == b',').any(|t| {
            let t = t.trim_ascii();
            t == b"*" || t.strip_prefix(b"W/").unwrap_or(t) == &*e.etag
        });
    }
    if let Some(ims) = h.if_modified_since
        && let Ok(s) = std::str::from_utf8(ims)
        && let Ok(t) = httpdate::parse_http_date(s)
    {
        let it = t
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        return e.mtime_secs <= it;
    }
    false
}

/// Write the response for `h` into `out`. Returns the status and, for bodies too large to
/// copy, the body to send after `out`. None means the full pipeline should answer.
pub fn serve(
    plan: &FilesPlan,
    h: &Head,
    out: &mut Vec<u8>,
    server_header: bool,
) -> Option<(u16, Option<Bytes>)> {
    let head_only = match h.method {
        "GET" => false,
        "HEAD" => true,
        _ => return None,
    };
    if h.body != 0 || h.range {
        return None;
    }
    let path = h.target.split('?').next().unwrap_or("/");
    if !clean(path.as_bytes()) {
        return None;
    }
    CACHE.with(|c| {
        let mut c = c.borrow_mut();
        let c = &mut *c;
        if c.plans.len() > 64 && !c.plans.contains_key(&plan.id) {
            // configs come and go on reload: drop what old generations left behind
            c.plans.clear();
            c.bytes = 0;
        }
        let map = c.plans.entry(plan.id).or_default();
        let now = Instant::now();
        let fresh = match map.get_mut(path.as_bytes()) {
            Some(e) if now.duration_since(e.checked) < VALID => true,
            Some(e) if still_valid(e) => {
                e.checked = now;
                true
            }
            Some(_) => {
                if let Some(old) = map.remove(path.as_bytes()) {
                    c.bytes = c.bytes.saturating_sub(old.bytes());
                }
                false
            }
            None => false,
        };
        if !fresh {
            let e = load(plan, path)?;
            if map.len() >= MAX_ENTRIES || c.bytes + e.bytes() > MAX_BYTES {
                map.clear();
                c.bytes = 0;
            }
            c.bytes += e.bytes();
            map.insert(path.as_bytes().into(), e);
        }
        let e = map.get_mut(path.as_bytes())?;

        let status = if not_modified(e, h) { 304 } else { 200 };
        // pick the first configured encoding the client accepts
        let mut chosen = None;
        if e.compressible
            && let (Some(ep), Some(accept)) = (&plan.enc, h.accept_encoding)
            && let Ok(accept) = std::str::from_utf8(accept)
            && let Some(enc) = ep
                .encs
                .iter()
                .copied()
                .find(|x| file_server::accepts(accept, x.name()))
        {
            let i = slot(enc);
            if e.variants[i].is_none()
                && let Some(v) = make_variant(e, enc, ep.level)
            {
                c.bytes += v.body.len();
                e.variants[i] = Some(v);
            }
            if e.variants[i].is_some() {
                chosen = Some(i);
            }
        }
        let v = match chosen {
            Some(i) => e.variants[i].as_ref()?,
            None => &e.identity,
        };

        out.extend_from_slice(super::status_line(status));
        if server_header {
            out.extend_from_slice(b"Server: nginr\r\n");
        }
        super::push_date(out);
        out.extend_from_slice(&e.common);
        if status == 304 {
            // validators only: no entity length for a response without a body
            let etag_line = v
                .head
                .split_inclusive(|b| *b == b'\n')
                .next()
                .unwrap_or(&[]);
            out.extend_from_slice(etag_line);
        } else {
            out.extend_from_slice(&v.head);
        }
        if h.close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        if status == 304 || head_only || v.body.is_empty() {
            return Some((status, None));
        }
        if v.body.len() <= super::INLINE_BODY {
            out.extend_from_slice(&v.body);
            Some((status, None))
        } else {
            Some((status, Some(v.body.clone())))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::clean;

    #[test]
    fn only_plain_paths_are_fast() {
        for ok in ["/", "/a/b.txt", "/a-b_c/d.min.js", "/dir/"] {
            assert!(clean(ok.as_bytes()), "{ok}");
        }
        for bad in [
            "/../etc/passwd",
            "/a/../b",
            "/a/./b",
            "/.env",
            "/a//b",
            "/a%2fb",
            "/a\\b",
            "/caf\u{e9}",
        ] {
            assert!(!clean(bad.as_bytes()), "{bad}");
        }
    }
}
