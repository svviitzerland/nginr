//! Static file server: index files, precompressed sidecars (.br/.zst/.gz), ETag/Last-Modified
//! conditional requests, byte ranges, directory listing and an nginx-style open file cache
//! that keeps small hot files in memory.

use crate::config::parser::Node;
use crate::http::{BoxFut, Ctx, Handler, HandlerResult, Next, Req, Resp, error_response};
use bytes::Bytes;
use http::{HeaderValue, Method, Response, StatusCode, header};
use http_body_util::{BodyExt, StreamBody};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

/// Files up to this size are served from memory once read (open file cache).
const SMALL_FILE: u64 = 1024 * 1024;
/// How much of a file is read at once, at most and to begin with where one connection can
/// ask for many.
const CHUNK: usize = 128 * 1024;
const FIRST: usize = 16 * 1024;

#[derive(Clone)]
pub struct Meta {
    pub is_dir: bool,
    pub is_file: bool,
    pub len: u64,
    pub mtime: SystemTime,
}

/// How long a stat() result or cached file stays valid before it is checked again
/// (nginx `open_file_cache_valid`).
const VALID: Duration = Duration::from_secs(1);
/// Per-thread entry limit. Each worker keeps its own cache, like an nginx worker process,
/// so the hot path takes no lock and touches no cache line another core writes.
const MAX_ENTRIES: usize = 16 * 1024;
/// Per-thread byte budget for cached file bodies.
const MAX_BYTES: usize = 64 * 1024 * 1024;

/// Ready-made response pieces for one file version.
#[derive(Clone)]
struct Hot {
    size: u64,
    mtime: SystemTime,
    data: Option<Bytes>,
    etag: HeaderValue,
    etag_str: Box<str>,
    last_modified: HeaderValue,
    content_type: HeaderValue,
    content_length: HeaderValue,
}

struct TlCache {
    meta: HashMap<PathBuf, (Option<Meta>, Instant), ahash::RandomState>,
    hot: HashMap<PathBuf, (Hot, Instant), ahash::RandomState>,
    bytes: usize,
}

thread_local! {
    static TL: RefCell<TlCache> = RefCell::new(TlCache {
        meta: HashMap::default(),
        hot: HashMap::default(),
        bytes: 0,
    });
}

pub fn stat(p: &Path) -> Option<Meta> {
    let now = Instant::now();
    let hit = TL.with(|c| {
        c.borrow()
            .meta
            .get(p)
            .filter(|(_, t)| now.duration_since(*t) < VALID)
            .map(|(m, _)| m.clone())
    });
    if let Some(m) = hit {
        return m;
    }
    let m = std::fs::metadata(p).ok().map(|m| Meta {
        is_dir: m.is_dir(),
        is_file: m.is_file(),
        len: m.len(),
        mtime: m.modified().unwrap_or(SystemTime::UNIX_EPOCH),
    });
    TL.with(|c| {
        let mut c = c.borrow_mut();
        if c.meta.len() >= MAX_ENTRIES {
            c.meta.clear();
        }
        c.meta.insert(p.to_path_buf(), (m.clone(), now));
    });
    m
}

fn forget(p: &Path) {
    TL.with(|c| c.borrow_mut().meta.remove(p));
}

fn hot(
    path: &Path,
    size: u64,
    mtime: SystemTime,
    encoding: Option<&str>,
    ctype_path: &Path,
) -> Option<Hot> {
    let now = Instant::now();
    let found = TL.with(|c| {
        c.borrow()
            .hot
            .get(path)
            .filter(|(h, t)| {
                h.size == size && h.mtime == mtime && now.duration_since(*t) < VALID * 60
            })
            .map(|(h, _)| h.clone())
    });
    if found.is_some() {
        return found;
    }
    let etag = etag_for(ctype_path, mtime, size, encoding);
    let data = if size <= SMALL_FILE {
        // a cold read of a small file is cheap; avoid the blocking-pool hop
        let d = std::fs::read(path).ok()?;
        if d.len() as u64 != size {
            // it changed since `stat` last looked
            forget(path);
            return None;
        }
        Some(Bytes::from(d))
    } else {
        None
    };
    let h = Hot {
        size,
        mtime,
        etag: HeaderValue::from_str(&etag).ok()?,
        etag_str: etag.into_boxed_str(),
        last_modified: HeaderValue::from_str(&httpdate::fmt_http_date(mtime)).ok()?,
        content_type: content_type(ctype_path),
        content_length: HeaderValue::from(size),
        data,
    };
    TL.with(|c| {
        let mut c = c.borrow_mut();
        let add = h.data.as_ref().map_or(0, |d| d.len());
        if c.hot.len() >= MAX_ENTRIES || c.bytes + add > MAX_BYTES {
            c.hot.clear();
            c.bytes = 0;
        }
        if let Some((old, _)) = c.hot.insert(path.to_path_buf(), (h.clone(), now)) {
            c.bytes -= old.data.as_ref().map_or(0, |d| d.len());
        }
        c.bytes += add;
    });
    Some(h)
}

/// Join a URL path onto root, refusing traversal outside it.
pub fn safe_join(root: &Path, url_path: &str) -> Option<PathBuf> {
    let decoded = percent_encoding::percent_decode_str(url_path)
        .decode_utf8()
        .ok()?;
    if decoded.contains('\0') {
        return None;
    }
    let mut out = root.to_path_buf();
    for comp in Path::new(decoded.as_ref()).components() {
        match comp {
            Component::Normal(c) => {
                let s = c.to_string_lossy();
                if s.contains('\\') && cfg!(windows) {
                    return None;
                }
                out.push(c)
            }
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Whether the part of `path` below `root` has a name starting with a dot. `.git`, `.env`
/// and `.htpasswd` end up in web roots by accident and are what scanners ask for first.
/// `.well-known` is meant to be public.
fn has_dotfile(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root)
        .unwrap_or(path)
        .components()
        .any(|c| {
            let n = c.as_os_str().as_encoded_bytes();
            n.first() == Some(&b'.') && n != b".well-known"
        })
}

/// Whether a URL path asks for a directory.
fn names_directory(url_path: &str) -> bool {
    let p = percent_encoding::percent_decode_str(url_path).decode_utf8_lossy();
    p.ends_with('/') || p.ends_with("/.")
}

pub struct FileServer {
    root: Option<PathBuf>,
    index: Vec<String>,
    browse: bool,
    hide: Vec<String>,
    precompressed: Vec<(&'static str, &'static str)>, // (encoding, extension)
    pass_thru: bool,
    /// Directories are for the next handler as well.
    pass_dirs: bool,
    status: Option<StatusCode>,
    /// Serve names that start with a dot.
    dotfiles: bool,
    /// `page.md` instead of `page.html` for clients that prefer Markdown, as AI agents do.
    markdown: bool,
}

impl FileServer {
    pub fn build(n: &Node) -> Result<FileServer, String> {
        let mut fs = FileServer {
            root: None,
            index: vec!["index.html".into(), "index.htm".into()],
            browse: false,
            hide: vec![],
            precompressed: vec![],
            pass_thru: false,
            pass_dirs: false,
            status: None,
            dotfiles: false,
            markdown: false,
        };
        for a in &n.args {
            match a.as_str() {
                "browse" => fs.browse = true,
                other => {
                    return Err(format!(
                        "{}: unknown file_server argument '{other}'",
                        n.loc()
                    ));
                }
            }
        }
        for c in n.children() {
            match c.name.as_str() {
                "root" => {
                    fs.root = Some(
                        c.args
                            .first()
                            .ok_or_else(|| format!("{}: root needs a path", c.loc()))?
                            .into(),
                    )
                }
                "index" => fs.index = c.args.clone(),
                "browse" => fs.browse = true,
                "hide" => fs.hide.extend(c.args.iter().cloned()),
                "pass_thru" => {
                    fs.pass_thru = true;
                    fs.pass_dirs = match c.args.first().map(String::as_str) {
                        None => false,
                        Some("dirs") => true,
                        Some(o) => {
                            return Err(format!("{}: pass_thru takes `dirs`, not `{o}`", c.loc()));
                        }
                    };
                }
                "markdown" => fs.markdown = true,
                "dotfiles" => fs.dotfiles = true,
                "status" => {
                    fs.status = Some(super::parse_status(
                        c.args.first().map(String::as_str).unwrap_or(""),
                        c,
                    )?)
                }
                "precompressed" => {
                    let list: Vec<&str> = if c.args.is_empty() {
                        vec!["br", "zstd", "gzip"]
                    } else {
                        c.args.iter().map(String::as_str).collect()
                    };
                    for e in list {
                        fs.precompressed.push(match e {
                            "br" => ("br", "br"),
                            "zstd" => ("zstd", "zst"),
                            "gzip" => ("gzip", "gz"),
                            other => {
                                return Err(format!(
                                    "{}: unknown precompressed format '{other}'",
                                    c.loc()
                                ));
                            }
                        });
                    }
                }
                other => return Err(format!("{}: unknown file_server option '{other}'", c.loc())),
            }
        }
        Ok(fs)
    }

    /// The fast lane serves plain file hits itself. Options that change what a hit looks
    /// like keep the site on the full pipeline.
    pub fn fast_plan(
        &self,
        outer_root: Option<PathBuf>,
        enc: Option<crate::fast::files::EncPlan>,
    ) -> Option<crate::fast::files::FilesPlan> {
        if self.markdown
            || !self.hide.is_empty()
            || !self.precompressed.is_empty()
            || self.status.is_some()
        {
            return None;
        }
        let root = self
            .root
            .clone()
            .or(outer_root)
            .unwrap_or_else(|| PathBuf::from("."));
        Some(crate::fast::files::FilesPlan::new(
            root,
            self.index.clone(),
            enc,
        ))
    }

    /// Whether `p` or a directory between it and `root` is on the `hide` list.
    fn hidden(&self, root: &Path, p: &Path) -> bool {
        !self.hide.is_empty()
            && p.ancestors()
                .take_while(|a| *a != root)
                .any(|a| self.hides(root, a))
    }

    fn hides(&self, root: &Path, p: &Path) -> bool {
        let name = p
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_default();
        self.hide.iter().any(|h| {
            if h.contains('*') && !h.contains('/') {
                crate::http::matcher::PathPattern::parse(h).matches(&name)
            } else if h.contains('*') {
                // from the root of the site, or a whole path of the file system
                use crate::http::matcher::PathPattern;
                let inside = p.strip_prefix(root).unwrap_or(p).to_string_lossy();
                let h = h.trim_start_matches("./");
                PathPattern::parse(h.trim_start_matches('/')).matches(&inside)
                    || PathPattern::parse(h).matches(&p.to_string_lossy())
            } else if h.contains('/') {
                p.to_string_lossy().contains(h.as_str())
            } else {
                name == *h
            }
        })
    }

    async fn serve(&self, req: &http::request::Parts, ctx: &mut Ctx) -> Option<Resp> {
        if req.method != Method::GET && req.method != Method::HEAD {
            if self.pass_thru {
                // for the app that comes after the files
                return None;
            }
            let mut r = error_response(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET, HEAD"));
            return Some(r);
        }
        let root = self
            .root
            .clone()
            .or_else(|| ctx.root.clone())
            .unwrap_or_else(|| PathBuf::from("."));
        let url_path = req.uri.path();
        let Some(mut path) = safe_join(&root, url_path) else {
            return Some(error_response(StatusCode::NOT_FOUND));
        };
        if (!self.dotfiles && has_dotfile(&root, &path)) || self.hidden(&root, &path) {
            return None;
        }
        let mut meta = stat(&path)?;
        if meta.is_dir && self.pass_dirs {
            return None;
        }
        if meta.is_dir {
            if !url_path.ends_with('/') {
                // canonical directory URL
                // seen from outside: a prefix may have been stripped on the way here
                let seen = ctx.original_uri.path();
                let seen = if seen.ends_with(url_path) {
                    seen
                } else {
                    url_path
                };
                // `//name/` would lead to another host
                let mut loc = format!("/{}/", seen.trim_start_matches('/'));
                if let Some(q) = req.uri.query() {
                    loc.push('?');
                    loc.push_str(q);
                }
                let mut r = Response::new(crate::http::empty_body());
                *r.status_mut() = StatusCode::PERMANENT_REDIRECT;
                r.headers_mut()
                    .insert(header::LOCATION, HeaderValue::from_str(&loc).ok()?);
                return Some(r);
            }
            let mut found = None;
            for idx in &self.index {
                let p = path.join(idx);
                if let Some(m) = stat(&p)
                    && m.is_file
                {
                    found = Some((p, m));
                    break;
                }
            }
            match found {
                Some((p, m)) => {
                    path = p;
                    meta = m;
                }
                None if self.browse => {
                    let hidden = |p: &Path| self.hidden(&root, p);
                    return Some(browse(&path, url_path, req, hidden).await);
                }
                None => return None,
            }
        } else if names_directory(url_path) {
            // `/page.html/` is not the file, and rules for `/page.html` did not see it
            return None;
        }
        if !meta.is_file || self.hidden(&root, &path) {
            return None;
        }
        let page = path.extension().is_some_and(|e| e == "html" || e == "htm");
        if !self.markdown || !page {
            return Some(self.serve_file(req, &path, meta).await);
        }
        let md = path.with_extension("md");
        let twin = stat(&md).filter(|m| m.is_file && !self.hidden(&root, &md));
        let mut r = match twin {
            Some(m) if prefers_markdown(&req.headers) => self.serve_file(req, &md, m).await,
            _ => self.serve_file(req, &path, meta).await,
        };
        r.headers_mut()
            .append(header::VARY, HeaderValue::from_static("Accept"));
        Some(r)
    }

    async fn serve_file(&self, req: &http::request::Parts, path: &Path, meta: Meta) -> Resp {
        match self.try_file(req, path, meta, true).await {
            Some(r) => r,
            // it was replaced since `stat` last looked, which has forgotten it now
            None => match stat(path) {
                Some(m) => self.try_file(req, path, m, false).await,
                None => None,
            }
            .unwrap_or_else(|| error_response(StatusCode::NOT_FOUND)),
        }
    }

    /// None if the file is not the one that `meta` describes and `strict` asks for that.
    async fn try_file(
        &self,
        req: &http::request::Parts,
        path: &Path,
        meta: Meta,
        strict: bool,
    ) -> Option<Resp> {
        // Precompressed sidecar?
        let mut encoding = None;
        let mut file_path = path.to_path_buf();
        let mut file_meta = meta.clone();
        if !self.precompressed.is_empty() {
            let accept = req
                .headers
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            for (enc, ext) in &self.precompressed {
                if accepts(accept, enc) {
                    let mut p = path.as_os_str().to_owned();
                    p.push(".");
                    p.push(ext);
                    let p = PathBuf::from(p);
                    if let Some(m) = stat(&p)
                        && m.is_file
                    {
                        encoding = Some(*enc);
                        file_path = p;
                        file_meta = m;
                        break;
                    }
                }
            }
        }
        let load = |m: &Meta| hot(&file_path, m.len, m.mtime, encoding, path);
        let Some(hot) = load(&file_meta).or_else(|| load(&stat(&file_path)?)) else {
            let e = std::fs::File::open(&file_path).err();
            let status = e.map_or(StatusCode::NOT_FOUND, |e| unreadable(&e));
            return Some(error_response(status));
        };
        let (size, mtime) = (hot.size, hot.mtime);
        let etag: &str = &hot.etag_str;

        let mut resp = Response::new(crate::http::empty_body());
        {
            let h = resp.headers_mut();
            h.reserve(8);
            h.insert(header::CONTENT_TYPE, hot.content_type.clone());
            h.insert(header::ETAG, hot.etag.clone());
            h.insert(header::LAST_MODIFIED, hot.last_modified.clone());
            h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
            if !self.precompressed.is_empty() {
                h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
            if let Some(e) = encoding {
                h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(e));
            }
        }
        let not_modified = |mut r: Resp| {
            *r.status_mut() = StatusCode::NOT_MODIFIED;
            r
        };

        // Conditional requests in the order of RFC 9110 section 13.2.2. First the ones that
        // ask for the file only if it is still the one the client knows.
        let field = |n| req.headers.get(n).and_then(|v| v.to_str().ok());
        let named = |n, weak| {
            let lines = req.headers.get_all(n);
            lines.iter().next()?;
            let hit =
                |v: &HeaderValue| crate::http::names_etag(v.as_bytes(), etag.as_bytes(), weak);
            Some(lines.iter().any(hit))
        };
        let changed = match (
            named(header::IF_MATCH, false),
            field(header::IF_UNMODIFIED_SINCE).map(httpdate::parse_http_date),
        ) {
            (Some(hit), _) => !hit,
            (None, Some(Ok(t))) => unix_secs(mtime) > unix_secs(t),
            _ => false,
        };
        if changed {
            return Some(error_response(StatusCode::PRECONDITION_FAILED));
        }
        // then If-None-Match, and If-Modified-Since only without it
        if let Some(hit) = named(header::IF_NONE_MATCH, true) {
            if hit {
                return Some(not_modified(resp));
            }
        } else if let Some(Ok(t)) = field(header::IF_MODIFIED_SINCE).map(httpdate::parse_http_date)
            && unix_secs(mtime) <= unix_secs(t)
        {
            return Some(not_modified(resp));
        }

        // Range (single range only; multi-range falls back to full content)
        let mut range: Option<(u64, u64)> = None;
        if let Some(rh) = req.headers.get(header::RANGE).and_then(|v| v.to_str().ok()) {
            let if_range_ok = match req
                .headers
                .get(header::IF_RANGE)
                .and_then(|v| v.to_str().ok())
            {
                None => true,
                // a date only if it is exactly the one we give
                Some(v) => {
                    v == etag
                        || httpdate::parse_http_date(v)
                            .is_ok_and(|t| unix_secs(t) == unix_secs(mtime))
                }
            };
            if if_range_ok {
                match parse_range(rh, size) {
                    RangeResult::Ok(s, e) => range = Some((s, e)),
                    RangeResult::Unsatisfiable => {
                        *resp.status_mut() = StatusCode::RANGE_NOT_SATISFIABLE;
                        resp.headers_mut().insert(
                            header::CONTENT_RANGE,
                            HeaderValue::from_str(&format!("bytes */{size}")).unwrap(),
                        );
                        return Some(resp);
                    }
                    RangeResult::Ignore => {}
                }
            }
        }
        let status = self.status.unwrap_or(if range.is_some() {
            StatusCode::PARTIAL_CONTENT
        } else {
            StatusCode::OK
        });
        let (start, end) = range.unwrap_or((0, size.saturating_sub(1)));
        let len = if size == 0 { 0 } else { end - start + 1 };
        *resp.status_mut() = status;
        if let Some((s, e)) = range {
            resp.headers_mut().insert(
                header::CONTENT_RANGE,
                HeaderValue::from_str(&format!("bytes {s}-{e}/{size}")).unwrap(),
            );
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        } else {
            resp.headers_mut()
                .insert(header::CONTENT_LENGTH, hot.content_length.clone());
        }

        if req.method == Method::HEAD || len == 0 {
            return Some(resp);
        }

        // Small files: serve from memory (open file cache).
        if let Some(data) = &hot.data {
            let body = if range.is_some() {
                data.slice(start as usize..(start + len) as usize)
            } else {
                data.clone()
            };
            *resp.body_mut() = crate::http::full_body(body);
            return Some(resp);
        }
        let builder = resp;

        // Open, check and read the start in one go: each trip to another thread takes time.
        let at = file_path.clone();
        let begin = match req.version {
            http::Version::HTTP_2 | http::Version::HTTP_3 => FIRST,
            _ => CHUNK,
        };
        let buf = room(len, begin);
        let open = move || {
            let mut f = std::fs::File::open(&at)?;
            // A file that only grew is served as far as it was. Anything else would be the
            // name and the length of one file with the bytes of another.
            if strict
                && let Ok(m) = f.metadata()
                && (m.len() < size || m.modified().is_ok_and(|t| t != mtime))
            {
                return Ok(None);
            }
            if start > 0 {
                f.seek(std::io::SeekFrom::Start(start))?;
            }
            read_part(f, buf).map(Some)
        };
        let (f, first) = match blocking(open).await {
            Ok(Some(x)) => x,
            Ok(None) => {
                forget(&file_path);
                forget(path);
                return None;
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                return Some(error_response(StatusCode::INTERNAL_SERVER_ERROR));
            }
            Err(e) => return Some(error_response(unreadable(&e))),
        };
        let mut resp = builder;
        *resp.body_mut() = StreamBody::new(rest_of(f, first, len, begin)).boxed_unsync();
        Some(resp)
    }
}

impl Handler for FileServer {
    fn handle<'a>(
        &'a self,
        req: Req,
        ctx: &'a mut Ctx,
        next: Next<'a>,
    ) -> BoxFut<'a, HandlerResult> {
        Box::pin(async move {
            let (parts, body) = req.into_parts();
            match self.serve(&parts, ctx).await {
                Some(r) => Ok(r),
                None if self.pass_thru => {
                    next.run(http::Request::from_parts(parts, body), ctx).await
                }
                None => Ok(error_response(StatusCode::NOT_FOUND)),
            }
        })
    }
    fn is_terminal(&self) -> bool {
        !self.pass_thru
    }
    fn fast(&self) -> Option<crate::http::FastKind<'_>> {
        Some(crate::http::FastKind::Files(self))
    }
}

/// What to answer when a file can not be opened. "Not found" is kept by caches and believed
/// by search engines, so it is only said when it is true.
fn unreadable(e: &std::io::Error) -> StatusCode {
    match e.raw_os_error() {
        Some(libc::EMFILE | libc::ENFILE) => StatusCode::SERVICE_UNAVAILABLE,
        Some(libc::EIO | libc::ENOMEM) => StatusCode::INTERNAL_SERVER_ERROR,
        _ => StatusCode::NOT_FOUND,
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    let r = tokio::task::spawn_blocking(f).await;
    r.unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

/// Room for the next `size` bytes, or for `left` if that is less. To be called by the
/// worker and not by the thread that reads: there are hundreds of those, and the allocator
/// would keep some memory for each.
fn room(left: u64, size: usize) -> Room {
    let n = left.min(size as u64) as usize;
    (Vec::with_capacity(n), n)
}
type Room = (Vec<u8>, usize);

/// Fill `b` with the next bytes of a file.
fn read_part(f: File, (mut b, n): Room) -> std::io::Result<(File, Bytes)> {
    let n = n as u64;
    if (&f).take(n).read_to_end(&mut b)? == 0 {
        // it got shorter: the length that was promised cannot be kept
        return Err(std::io::ErrorKind::UnexpectedEof.into());
    }
    Ok((f, b.into()))
}

/// A file from its first part on, `left` bytes in all. The parts begin small and grow, so
/// that a client that asks for many files and takes none of them costs little.
fn rest_of(
    f: File,
    first: Bytes,
    left: u64,
    size: usize,
) -> impl futures_util::Stream<Item = Result<http_body::Frame<Bytes>, crate::http::BoxError>> {
    let start = (Some(f), Some(first), left, size);
    futures_util::stream::try_unfold(start, |(mut f, first, left, size)| async move {
        if left == 0 {
            return Ok(None);
        }
        let (part, size) = match first {
            Some(p) => (p, size),
            None => {
                let Some(file) = f.take() else {
                    return Ok(None);
                };
                let size = (size * 2).min(CHUNK);
                let buf = room(left, size);
                let (file, p) = blocking(move || read_part(file, buf)).await?;
                f = Some(file);
                (p, size)
            }
        };
        let left = left - part.len() as u64;
        Ok(Some((http_body::Frame::data(part), (f, None, left, size))))
    })
}

/// File times are finer than the seconds HTTP dates have.
fn unix_secs(t: SystemTime) -> u64 {
    t.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Whether `Accept` names Markdown, and likes it at least as much as HTML.
fn prefers_markdown(h: &http::HeaderMap) -> bool {
    // how closely a range names HTML, and what it says then
    let (mut md, mut html) = (0.0, (0, 0.0));
    for v in h.get_all(header::ACCEPT) {
        for part in v.to_str().unwrap_or("").split(',') {
            let mut it = part.split(';').map(str::trim);
            let kind = it.next().unwrap_or("").to_ascii_lowercase();
            let q = it
                .find_map(|p| p.strip_prefix("q="))
                .map_or(1.0, |q| q.parse::<f32>().unwrap_or(0.0));
            let near = match kind.as_str() {
                "text/markdown" => {
                    md = q;
                    continue;
                }
                "text/html" => 3,
                "text/*" => 2,
                "*/*" => 1,
                _ => continue,
            };
            if near >= html.0 {
                html = (near, q);
            }
        }
    }
    md > 0.0 && md >= html.1
}

pub fn accepts(accept_encoding: &str, enc: &str) -> bool {
    // a name that is listed counts, `*` stands for the ones that are not
    let mut any = false;
    for part in accept_encoding.split(',') {
        let mut it = part.split(';');
        let name = it.next().unwrap_or("").trim();
        let q_zero = it.any(|p| {
            let p = p.trim();
            p == "q=0" || p == "q=0.0" || p == "q=0.00" || p == "q=0.000"
        });
        if name.eq_ignore_ascii_case(enc) {
            return !q_zero;
        }
        any |= name == "*" && !q_zero;
    }
    any
}

pub(crate) fn etag_for(path: &Path, mtime: SystemTime, size: u64, enc: Option<&str>) -> String {
    // `page.md` can be the answer for `page.html`, and they may be equally old and long
    let md = match path.extension() {
        Some(e) if e == "md" => "-md",
        _ => "",
    };
    let secs = mtime
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    match enc {
        Some(e) => format!("\"{secs:x}-{size:x}{md}-{e}\""),
        None => format!("\"{secs:x}-{size:x}{md}\""),
    }
}

pub fn content_type(path: &Path) -> HeaderValue {
    let m = mime_guess::from_path(path).first_or_octet_stream();
    let s = m.essence_str();
    let needs_charset = m.type_() == mime_guess::mime::TEXT
        || s == "application/javascript"
        || s == "application/json"
        || s == "image/svg+xml"
        || s == "application/xml";
    let v = if needs_charset {
        format!("{s}; charset=utf-8")
    } else {
        s.to_string()
    };
    HeaderValue::from_str(&v).unwrap_or(HeaderValue::from_static("application/octet-stream"))
}

pub(super) enum RangeResult {
    Ok(u64, u64),
    Unsatisfiable,
    Ignore,
}

pub(super) fn parse_range(h: &str, size: u64) -> RangeResult {
    let Some(spec) = h.strip_prefix("bytes=") else {
        return RangeResult::Ignore;
    };
    if spec.contains(',') {
        return RangeResult::Ignore;
    }
    let Some((a, b)) = spec.trim().split_once('-') else {
        return RangeResult::Ignore;
    };
    if size == 0 {
        // there is nothing to leave out
        return RangeResult::Ignore;
    }
    if a.is_empty() {
        // suffix: last N bytes
        let Ok(n) = b.parse::<u64>() else {
            return RangeResult::Ignore;
        };
        if n == 0 {
            return RangeResult::Unsatisfiable;
        }
        let n = n.min(size);
        return RangeResult::Ok(size - n, size - 1);
    }
    let Ok(start) = a.parse::<u64>() else {
        return RangeResult::Ignore;
    };
    if start >= size {
        return RangeResult::Unsatisfiable;
    }
    let end = if b.is_empty() {
        size - 1
    } else {
        match b.parse::<u64>() {
            Ok(e) if e >= start => e.min(size - 1),
            _ => return RangeResult::Ignore,
        }
    };
    RangeResult::Ok(start, end)
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

async fn browse(
    dir: &Path,
    url_path: &str,
    req: &http::request::Parts,
    hidden: impl Fn(&Path) -> bool,
) -> Resp {
    let mut entries = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(dir).await {
        while let Ok(Some(e)) = rd.next_entry().await {
            let name = e.file_name().to_string_lossy().to_string();
            if name.starts_with('.') || hidden(&e.path()) {
                continue;
            }
            let meta = e.metadata().await.ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
            let mtime = meta
                .and_then(|m| m.modified().ok())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            entries.push((name, is_dir, size, mtime));
        }
    }
    entries.sort_by(|a, b| {
        b.1.cmp(&a.1)
            .then_with(|| a.0.to_lowercase().cmp(&b.0.to_lowercase()))
    });
    let wants_json = req
        .headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"));
    if wants_json {
        let items: Vec<serde_json::Value> = entries
            .iter()
            .map(|(n, d, s, m)| {
                serde_json::json!({
                    "name": n, "is_dir": d, "size": s,
                    "mod_time": httpdate::fmt_http_date(*m),
                    "url": format!("{}{}", n, if *d { "/" } else { "" }),
                })
            })
            .collect();
        let mut r = Response::new(crate::http::full_body(
            serde_json::to_vec(&items).unwrap_or_default(),
        ));
        r.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        return r;
    }
    let title = html_escape(&percent_encoding::percent_decode_str(url_path).decode_utf8_lossy());
    let mut html = format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\"><title>{title}</title>\
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:2rem auto;max-width:56rem;padding:0 1rem;color:#222}}\
table{{width:100%;border-collapse:collapse}}td,th{{padding:.35rem .5rem;text-align:left;border-bottom:1px solid #eee}}\
th{{font-weight:600}}a{{color:#0550ae;text-decoration:none}}a:hover{{text-decoration:underline}}.s,.t{{color:#666;white-space:nowrap}}\
@media(prefers-color-scheme:dark){{body{{background:#111;color:#ddd}}a{{color:#6cb6ff}}td,th{{border-color:#2a2a2a}}}}</style></head>\
<body><h1>{title}</h1><table><tr><th>Name</th><th class=s>Size</th><th class=t>Modified</th></tr>"
    );
    if url_path != "/" {
        html.push_str("<tr><td><a href=\"../\">../</a></td><td></td><td></td></tr>");
    }
    for (name, is_dir, size, mtime) in &entries {
        let href = percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
            .to_string();
        let slash = if *is_dir { "/" } else { "" };
        let sz = if *is_dir {
            "—".to_string()
        } else {
            human_size(*size)
        };
        html.push_str(&format!(
            "<tr><td><a href=\"{href}{slash}\">{}{slash}</a></td><td class=s>{sz}</td><td class=t>{}</td></tr>",
            html_escape(name),
            httpdate::fmt_http_date(*mtime)
        ));
    }
    html.push_str("</table><p class=t>nginr</p></body></html>");
    let mut r = Response::new(crate::http::full_body(html));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    r
}

fn human_size(n: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// Whatever a URL says, the file is below the root, and a range is inside the file.
#[cfg(fuzzing)]
pub fn fuzz(text: &str) {
    let root = Path::new("/srv/root");
    for path in [text, &crate::http::canonical_path(text)] {
        if let Some(p) = safe_join(root, path) {
            assert!(p.starts_with(root));
            assert!(!p.components().any(|c| c == Component::ParentDir));
        }
    }
    for size in [0, 1, 1000, u64::MAX] {
        if let RangeResult::Ok(a, b) = parse_range(text, size) {
            assert!(a <= b && b < size);
        }
    }
    accepts(text, "gzip");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn traversal_blocked() {
        let r = Path::new("/srv");
        assert_eq!(
            safe_join(r, "/a/b.txt"),
            Some(PathBuf::from("/srv/a/b.txt"))
        );
        assert_eq!(safe_join(r, "/../etc/passwd"), None);
        assert_eq!(safe_join(r, "/%2e%2e/etc/passwd"), None);
        assert_eq!(safe_join(r, "/a/%00"), None);
    }

    #[test]
    fn ranges() {
        assert!(matches!(
            parse_range("bytes=0-9", 100),
            RangeResult::Ok(0, 9)
        ));
        assert!(matches!(
            parse_range("bytes=-10", 100),
            RangeResult::Ok(90, 99)
        ));
        assert!(matches!(
            parse_range("bytes=50-", 100),
            RangeResult::Ok(50, 99)
        ));
        assert!(matches!(
            parse_range("bytes=100-", 100),
            RangeResult::Unsatisfiable
        ));
        assert!(matches!(
            parse_range("bytes=0-1,3-4", 100),
            RangeResult::Ignore
        ));
    }

    #[test]
    fn accept_encoding() {
        assert!(accepts("gzip, br;q=0.9", "br"));
        assert!(!accepts("gzip, br;q=0", "br"));
        assert!(accepts("*", "zstd"));
    }

    /// A file comes whole and in small parts first. One that got shorter is an error and not
    /// a shorter answer.
    #[tokio::test]
    async fn a_file_is_read_in_growing_parts() {
        use futures_util::StreamExt;
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().join("f");
        let data: Vec<u8> = (0..700_001u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&at, &data).unwrap();
        let read = async |left: u64| {
            let (f, first) = read_part(File::open(&at).unwrap(), room(left, FIRST)).unwrap();
            let parts = rest_of(f, first, left, FIRST).collect::<Vec<_>>().await;
            let bytes = |p: Result<http_body::Frame<Bytes>, _>| p.ok()?.into_data().ok();
            parts.into_iter().map(bytes).collect::<Vec<_>>()
        };
        let parts: Vec<Bytes> = read(700_001).await.into_iter().flatten().collect();
        let sizes: Vec<usize> = parts.iter().map(|p| p.len() / 1024).collect();
        assert_eq!(sizes, [16, 32, 64, 128, 128, 128, 128, 59]);
        assert_eq!(parts.concat(), data);
        assert_eq!(read(10).await, [Some(Bytes::copy_from_slice(&data[..10]))]);
        assert_eq!(read(700_002).await.last(), Some(&None));
    }
}
