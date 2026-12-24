//! Static files on the fast lane: each file is kept per worker as ready-to-send header
//! bytes plus body, and so is every compressed variant. A hit is a hash lookup and a copy
//! into the write buffer. Compression runs once per file version, not once per request.

use super::{Head, hpack, qpack};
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
    extra: super::Extra,
}

impl FilesPlan {
    pub fn new(root: PathBuf, index: Vec<String>, enc: Option<EncPlan>) -> FilesPlan {
        FilesPlan {
            id: IDS.fetch_add(1, Ordering::Relaxed),
            root,
            index,
            enc,
            extra: Default::default(),
        }
    }

    /// Fixed fields from `header` directives, sent with every response.
    pub fn with_extra(mut self, extra: super::Extra) -> FilesPlan {
        self.extra = extra;
        self
    }
}

/// The same fields for HTTP/2 and HTTP/3.
#[derive(Default)]
struct Both {
    h2: Vec<u8>,
    h3: Vec<u8>,
}

impl Both {
    fn put(&mut self, name: &str, value: &[u8]) {
        hpack::put_field(&mut self.h2, name, value);
        qpack::put_field(&mut self.h3, name, value);
    }
}

struct Variant {
    /// Entity headers that differ per encoding, each line CRLF-terminated. ETag first.
    head: Box<[u8]>,
    /// The same fields as an HPACK fragment, and how much of it is the ETag.
    h2: Box<[u8]>,
    h2_etag: usize,
    /// And as a QPACK fragment.
    h3: Box<[u8]>,
    h3_etag: usize,
    /// How much of `head` a 304 repeats.
    h1_validators: usize,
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
    common_h2: Box<[u8]>,
    common_h3: Box<[u8]>,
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
    } else if url_path.ends_with('/') {
        return None;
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
    // a type that can be compressed varies by Accept-Encoding, even while this file is
    // too small to be worth it
    let varies = plan.enc.is_some()
        && ctype
            .to_str()
            .is_ok_and(|ct| encode::compressible(ct) && !ct.starts_with("text/event-stream"));
    let compressible = varies && plan.enc.as_ref().is_some_and(|e| size >= e.min_len);
    let modified = httpdate::fmt_http_date(mtime);
    let mut common = Vec::with_capacity(160);
    let mut common_b = Both::default();
    common.extend_from_slice(b"Content-Type: ");
    common.extend_from_slice(ctype.as_bytes());
    common.extend_from_slice(b"\r\nLast-Modified: ");
    common.extend_from_slice(modified.as_bytes());
    common.extend_from_slice(b"\r\n");
    common_b.put("content-type", ctype.as_bytes());
    common_b.put("last-modified", modified.as_bytes());
    if varies {
        common.extend_from_slice(b"Vary: Accept-Encoding\r\n");
        common_b.put("vary", b"Accept-Encoding");
    }
    let length = size.to_string();
    let mut head = Vec::with_capacity(96);
    head.extend_from_slice(b"ETag: ");
    head.extend_from_slice(etag.as_bytes());
    head.extend_from_slice(b"\r\nAccept-Ranges: bytes\r\n");
    let h1_validators = head.len();
    head.extend_from_slice(b"Content-Length: ");
    head.extend_from_slice(length.as_bytes());
    head.extend_from_slice(b"\r\n");
    let mut b = Both::default();
    b.put("etag", etag.as_bytes());
    b.put("accept-ranges", b"bytes");
    let (h2_etag, h3_etag) = (b.h2.len(), b.h3.len());
    b.put("content-length", length.as_bytes());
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
        common_h2: common_b.h2.into(),
        common_h3: common_b.h3.into(),
        identity: Variant {
            head: head.into_boxed_slice(),
            h2: b.h2.into(),
            h2_etag,
            h3: b.h3.into(),
            h3_etag,
            h1_validators,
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
    head.extend_from_slice(b"\r\n");
    let h1_validators = head.len();
    head.extend_from_slice(b"Content-Encoding: ");
    head.extend_from_slice(enc.name().as_bytes());
    head.extend_from_slice(b"\r\nContent-Length: ");
    let length = body.len().to_string();
    head.extend_from_slice(length.as_bytes());
    head.extend_from_slice(b"\r\n");
    let mut weak = Vec::with_capacity(e.etag.len() + 2);
    weak.extend_from_slice(b"W/");
    weak.extend_from_slice(&e.etag);
    let mut b = Both::default();
    b.put("etag", &weak);
    let (h2_etag, h3_etag) = (b.h2.len(), b.h3.len());
    b.put("content-encoding", enc.name().as_bytes());
    b.put("content-length", length.as_bytes());
    Some(Variant {
        head: head.into_boxed_slice(),
        h2: b.h2.into(),
        h2_etag,
        h3: b.h3.into(),
        h3_etag,
        h1_validators,
        body,
    })
}

fn not_modified(e: &Entry, h: &Query) -> bool {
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

/// What the fast lane needs to know about a request to answer it from the cache.
pub struct Query<'a> {
    /// Path without the query string.
    pub path: &'a str,
    pub head_only: bool,
    pub if_none_match: Option<&'a [u8]>,
    pub if_modified_since: Option<&'a [u8]>,
    pub accept_encoding: Option<&'a [u8]>,
}

/// A cached response, ready to serialize for either protocol.
pub struct Hit<'a> {
    pub status: u16,
    /// HTTP/1 header lines: for every status, and for this variant.
    pub common: &'a [u8],
    pub head: &'a [u8],
    /// The same as HPACK fragments.
    pub common_h2: &'a [u8],
    pub head_h2: &'a [u8],
    /// And as QPACK fragments.
    pub common_h3: &'a [u8],
    pub head_h3: &'a [u8],
    pub extra_h3: &'a [u8],
    /// None when the response has no body (HEAD, 304, empty file).
    pub body: Option<&'a Bytes>,
    /// The Content-Length sent, if one was.
    pub length: Option<u64>,
    /// Fields from `header` directives, in both forms.
    pub extra: &'a [u8],
    pub extra_h2: &'a [u8],
}

/// What `serve` wrote.
pub struct Served {
    pub status: u16,
    pub size: Option<u64>,
    /// A body too large to copy: it follows the head in the write buffer.
    pub big: Option<Bytes>,
}

/// Find the cached response for `q` and hand it to `f`. None means the full pipeline
/// should answer (not a plain file hit).
/// `now` is the caller's reading of the clock.
pub fn lookup<R>(plan: &FilesPlan, q: &Query, now: Instant, f: impl FnOnce(Hit) -> R) -> Option<R> {
    let path = q.path;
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
                // the byte budget is shared by every site on this worker
                c.plans.values_mut().for_each(|m| m.clear());
                c.bytes = 0;
            }
            c.bytes += e.bytes();
            c.plans
                .entry(plan.id)
                .or_default()
                .insert(path.as_bytes().into(), e);
        }
        let e = c.plans.get_mut(&plan.id)?.get_mut(path.as_bytes())?;

        let status = if not_modified(e, q) { 304 } else { 200 };
        // pick the first configured encoding the client accepts
        let mut chosen = None;
        if e.compressible
            && let (Some(ep), Some(accept)) = (&plan.enc, q.accept_encoding)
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
                && c.bytes + v.body.len() <= MAX_BYTES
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
        let (head, head_h2, head_h3) = if status == 304 {
            // validators only: no entity length for a response without a body
            (
                &v.head[..v.h1_validators],
                &v.h2[..v.h2_etag],
                &v.h3[..v.h3_etag],
            )
        } else {
            (&*v.head, &*v.h2, &*v.h3)
        };
        let bodyless = status == 304 || q.head_only || v.body.is_empty();
        Some(f(Hit {
            status,
            common: &e.common,
            head,
            common_h2: &e.common_h2,
            head_h2,
            common_h3: &e.common_h3,
            head_h3,
            extra_h3: &plan.extra.h3,
            body: (!bodyless).then_some(&v.body),
            length: (status != 304).then_some(v.body.len() as u64),
            extra: &plan.extra.h1,
            extra_h2: &plan.extra.h2,
        }))
    })
}

/// Write the HTTP/1 response for `h` into `out`. Returns the status and, for bodies too
/// large to copy, the body to send after `out`. None: the full pipeline should answer.
pub fn serve(
    plan: &FilesPlan,
    h: &Head,
    out: &mut Vec<u8>,
    server_header: bool,
    now: Instant,
) -> Option<Served> {
    let head_only = match h.method {
        "GET" => false,
        "HEAD" => true,
        _ => return None,
    };
    if h.body != 0 || h.range {
        return None;
    }
    let q = Query {
        path: h.target.split('?').next().unwrap_or("/"),
        head_only,
        if_none_match: h.if_none_match,
        if_modified_since: h.if_modified_since,
        accept_encoding: h.accept_encoding,
    };
    lookup(plan, &q, now, |hit| {
        out.extend_from_slice(super::status_line(hit.status));
        if server_header {
            out.extend_from_slice(b"Server: nginr\r\n");
        }
        super::push_date_at(out, now);
        out.extend_from_slice(hit.common);
        out.extend_from_slice(hit.head);
        out.extend_from_slice(hit.extra);
        if h.close {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(b"\r\n");
        let big = match hit.body {
            Some(b) if b.len() <= super::INLINE_BODY => {
                out.extend_from_slice(b);
                None
            }
            Some(b) => Some(b.clone()),
            None => None,
        };
        Served {
            status: hit.status,
            size: hit.length,
            big,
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

    /// Whatever path the fast lane takes as plain resolves inside the root, has no hidden
    /// or relative component, and means the same thing to the full pipeline.
    #[test]
    fn fuzz_plain_paths() {
        let mut rng = fastrand::Rng::with_seed(0x70617468);
        let parts: [&str; 16] = [
            "/",
            "..",
            ".",
            "a",
            "b.txt",
            "%2e",
            "%2F",
            "\\",
            "\0",
            ".env",
            "//",
            "/./",
            "/../",
            "é",
            "%",
            "index.html",
        ];
        let root = std::path::Path::new("/srv/www");
        let mut plain = 0;
        for _ in 0..200_000 {
            let mut p = String::from("/");
            for _ in 0..rng.usize(..6) {
                p.push_str(parts[rng.usize(..parts.len())]);
                if rng.bool() {
                    p.push('/');
                }
            }
            if !clean(p.as_bytes()) {
                continue;
            }
            plain += 1;
            let joined = crate::http::handlers::file_server::safe_join(root, &p)
                .unwrap_or_else(|| panic!("pipeline refuses {p:?}"));
            assert!(joined.starts_with(root), "{p:?} -> {joined:?}");
            for comp in p.split('/') {
                assert!(!comp.starts_with('.'), "{p:?}");
            }
            assert!(
                !p.contains('%') && !p.contains('\\') && !p.contains("//"),
                "{p:?}"
            );
            // nothing to normalize: the path names the file as written
            assert_eq!(joined, root.join(p.trim_start_matches('/')), "{p:?}");
        }
        assert!(plain > 1000, "the generator made {plain} plain paths");
    }
}
