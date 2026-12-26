//! Proxying a request that came over HTTP/2 or HTTP/3 and has no body, which is most of
//! them. The request head is written straight from the decoded fields, and the response head
//! goes from the upstream's bytes into the client's compressed form in one step. Everything
//! else, a request with a body first of all, takes the full pipeline.

use super::*;
use crate::config::build::Site;
use crate::fast::{Gate, Kept, Line, Plan, Serve};
use crate::http::FastKind;
use bytes::Bytes;

/// The way back to the client of one request.
pub(crate) trait Out: Send {
    type Form: Form;
    /// A buffer to write a response head into.
    fn begin() -> Vec<u8>;
    /// A response that is complete.
    fn whole(&mut self, head: Vec<u8>, body: &[u8]);
    /// The head of a response whose body follows.
    fn head(&mut self, head: Vec<u8>);
    /// A piece of the body. Waits while the client is slower than the upstream. False once
    /// nobody wants more of it.
    fn data(&mut self, data: Bytes) -> impl Future<Output = bool> + Send;
    fn end(&mut self, trailers: &[httparse::Header<'_>]);
    /// The response broke off.
    fn reset(&mut self);
}

/// A request on its way to an upstream.
pub(crate) struct Relay {
    pub site: Arc<Site>,
    /// The request head for the upstream.
    pub head: Vec<u8>,
    pub remote: IpAddr,
    pub client: IpAddr,
    pub proto: &'static str,
    pub started: Instant,
    pub head_only: bool,
    pub server_header: bool,
    /// For the access log, if there is one.
    pub kept: Option<Kept>,
}

/// Take `n` bytes out of a buffer. A large piece is handed on as it is. A small one is
/// copied, or a few bytes would keep the whole buffer in memory.
fn piece(buf: &mut BytesMut, n: usize) -> Bytes {
    if n >= 16 * 1024 && n * 2 >= buf.capacity() {
        return buf.split_to(n).freeze();
    }
    let b = Bytes::copy_from_slice(&buf[..n]);
    buf.advance(n);
    b
}

impl Relay {
    pub async fn run<O: Out>(self: Box<Self>, mut out: O) {
        let Some(Plan {
            serve: Serve::Proxy(h, extra),
            gate,
        }) = &self.site.fast
        else {
            return out.reset();
        };
        let Some(FastKind::Proxy(rp)) = h.fast() else {
            return out.reset();
        };
        let mut end = End {
            r: &self,
            rp,
            seen: Seen::default(),
        };
        rp.relay(&self, gate, extra, &mut out, &mut end.seen).await;
    }
}

/// Counts and logs a request once it is over. A client that leaves aborts the task, and
/// that must not keep its request out of the log.
struct End<'a> {
    r: &'a Relay,
    rp: &'a ReverseProxy,
    seen: Seen,
}

impl Drop for End<'_> {
    fn drop(&mut self) {
        let (r, seen) = (self.r, &self.seen);
        if seen.status == 0 {
            return;
        }
        let took = r.started.elapsed().as_secs_f64();
        r.site.stats.observe(seen.status, took);
        if let (Some(l), Some(k)) = (&r.site.log, &r.kept) {
            let line = Line {
                remote: r.remote,
                client: r.client,
                method: k.text(0),
                host: k.text(1),
                uri: k.text(2),
                proto: r.proto,
                status: seen.status,
                size: seen.size,
                started: r.started,
                user_agent: k.get(3),
                referer: k.get(4),
                upstream: seen.upstream.map(|i| self.rp.fast_upstream(i)),
            };
            crate::fast::log(l, line);
        }
    }
}

impl ReverseProxy {
    async fn relay<O: Out>(
        &self,
        r: &Relay,
        gate: &Gate,
        extra: &crate::fast::Extra,
        out: &mut O,
        seen: &mut Seen,
    ) {
        let started = r.started;
        let mut tried = Tried::default();
        let failed = loop {
            let Some(idx) = self.policy.pick(&self.ups, &tried.now, |_| String::new()) else {
                break 503;
            };
            let up = &self.ups[idx];
            let st = &up.state;
            let busy = crate::proxy::upstream::BusyRef::new(st);
            st.requests.inc();
            crate::metrics::UPSTREAM_REQUESTS.inc();
            seen.upstream = Some(idx);
            let first = tried.count == 0;
            let got = self.relay_once(r, gate, extra, out, up, seen, first).await;
            drop(busy);
            if self.learns && matches!(got, Err(Fail::Late | Fail::Upstream { .. })) {
                st.learned.failed();
            }
            match got {
                Ok(done) => {
                    let took = done.duration_since(started);
                    // as in `fast_run`
                    if fastrand::u8(..) < 4 {
                        st.last_latency_us
                            .store(took.as_micros() as u64, Ordering::Relaxed);
                    }
                    return;
                }
                Err(Fail::Client) => return,
                Err(Fail::Late) => {
                    out.reset();
                    st.record_failure(self.max_fails, self.fail_duration);
                    crate::metrics::UPSTREAM_ERRORS.inc();
                    tracing::warn!(upstream = %up.hostport, "upstream failed mid response");
                    return;
                }
                Err(Fail::Upstream { connect, status }) => {
                    // there is no body, and GET and HEAD may be sent twice
                    let again = connect || status == 502;
                    if !self.try_next(idx, status, again, &mut tried, started).await {
                        break status;
                    }
                }
            }
        };
        let mut b = O::begin();
        O::Form::status(&mut b, failed, "");
        if r.server_header {
            O::Form::server(&mut b);
        }
        O::Form::date(&mut b);
        O::Form::length(&mut b, 0);
        O::Form::extra(&mut b, extra);
        out.whole(b, b"");
        (seen.status, seen.size) = (failed, Some(0));
        gate.count(r.client, failed);
    }

    /// One try against one upstream. The time at its end.
    #[allow(clippy::too_many_arguments)]
    async fn relay_once<O: Out>(
        &self,
        r: &Relay,
        gate: &Gate,
        extra: &crate::fast::Extra,
        out: &mut O,
        up: &Upstream,
        seen: &mut Seen,
        first: bool,
    ) -> Result<Instant, Fail> {
        let deadline = self
            .resp_header_timeout
            .map(|t| tokio::time::Instant::now() + t);
        // the task runs as soon as the request is there, so its time will do
        let now = if first { r.started } else { Instant::now() };
        let mut pooled = pool_take(&up.hostport, now, self.tcfg.idle_timeout);
        let mut block = O::begin();
        let start = block.len();
        let (mut conn, head) = loop {
            // An idle connection may have been closed a moment ago. If nothing at all came
            // back, try once more on a new one.
            let reused = pooled.is_some();
            let mut conn = match pooled.take() {
                Some(c) => c,
                None => within(deadline, self.dial(up)).await.ok_or(TIMED_OUT)??,
            };
            conn.buf.clear();
            block.truncate(start);
            let asked = self.ask::<O::Form>(&mut conn, r, extra, &mut block);
            match within(deadline, asked).await.ok_or(TIMED_OUT)? {
                Ok(h) => break (conn, h),
                Err(Fail::Upstream { status: 502, .. }) if reused && conn.buf.is_empty() => {}
                Err(e) => return Err(e),
            }
        };
        conn.buf.advance(head.len);
        if self.learns {
            up.state.learned.answer(head.status, Some(now.elapsed()));
        }
        // From here on the response counts, even if the rest of it fails or the client does
        // not wait for it. Else a `ban` would never see who leaves early.
        (seen.status, seen.size) = (head.status, head.length);
        gate.count(r.client, head.status);
        if !self.unhealthy_status.is_empty()
            && let Ok(s) = StatusCode::from_u16(head.status)
            && self.unhealthy_status.iter().any(|p| status_matches(p, s))
        {
            up.state.record_failure(self.max_fails, self.fail_duration);
        }
        match head.framing {
            Framing::None => out.whole(block, b""),
            Framing::Len(n) if n <= conn.buf.len() as u64 => {
                out.whole(block, &conn.buf[..n as usize]);
                conn.buf.advance(n as usize);
            }
            Framing::Len(mut left) => {
                out.head(block);
                loop {
                    let n = left.min(conn.buf.len() as u64) as usize;
                    left -= n as u64;
                    if n > 0 && !out.data(piece(&mut conn.buf, n)).await {
                        return Err(Fail::Client);
                    }
                    if left == 0 {
                        break;
                    }
                    if self.more(&mut conn, left).await? == 0 {
                        return Err(Fail::Late);
                    }
                }
                out.end(&[]);
            }
            Framing::Chunked => {
                let (mut ck, mut trailers) = (Chunked::new(), Vec::new());
                let mut head = Some(block);
                loop {
                    let mut data = Vec::with_capacity(conn.buf.len());
                    let n = ck
                        .walk(&conn.buf, |trailer, b| match trailer {
                            true => trailers.extend_from_slice(b),
                            false => data.extend_from_slice(b),
                        })
                        .map_err(|_| Fail::Late);
                    if let Some(h) = head.take() {
                        // most answers that came in chunks are here at once
                        if ck.done() && trailers.is_empty() && n.is_ok() {
                            out.whole(h, &data);
                            conn.buf.advance(n?);
                            break;
                        }
                        out.head(h);
                    }
                    conn.buf.advance(n?);
                    if trailers.len() > MAX_RESP_HEAD {
                        return Err(Fail::Late);
                    }
                    // what waits for the client is counted by its length
                    if data.len() < data.capacity() / 2 {
                        data.shrink_to_fit();
                    }
                    if !data.is_empty() && !out.data(data.into()).await {
                        return Err(Fail::Client);
                    }
                    if ck.done() {
                        trailers.extend_from_slice(b"\r\n");
                        let mut slots = [httparse::EMPTY_HEADER; MAX_RESP_HEADERS];
                        let Ok(httparse::Status::Complete((_, t))) =
                            httparse::parse_headers(&trailers, &mut slots)
                        else {
                            return Err(Fail::Late);
                        };
                        // as `GuardedBody` does it
                        let ok =
                            |t: &httparse::Header| !hop(t.name) && !eq(t.name, "content-length");
                        let t: Vec<_> = t.iter().copied().filter(ok).collect();
                        out.end(&t);
                        break;
                    }
                    if self.more(&mut conn, u64::MAX).await? == 0 {
                        return Err(Fail::Late);
                    }
                }
            }
            Framing::UntilClose => {
                out.head(block);
                loop {
                    let n = conn.buf.len();
                    if n > 0 && !out.data(piece(&mut conn.buf, n)).await {
                        return Err(Fail::Client);
                    }
                    if self.more(&mut conn, u64::MAX).await? == 0 {
                        break;
                    }
                }
                out.end(&[]);
            }
        }
        let done = Instant::now();
        // anything left over is not part of this response: do not reuse the connection
        if head.keep && conn.buf.is_empty() {
            if conn.buf.capacity() > 16 * 1024 {
                conn.buf = BytesMut::with_capacity(8 * 1024);
            }
            let announced = head.keep_for.map(|s| Duration::from_secs(s as u64));
            conn.keep_for = crate::proxy::h1pool::usable_for(self.tcfg.idle_timeout, announced);
            conn.since = done;
            pool_put(&up.hostport, conn, self.tcfg.max_idle_per_host);
        }
        Ok(done)
    }

    /// Send the request and read until there is a final response head, which goes to `out`.
    async fn ask<F: Form>(
        &self,
        conn: &mut UpConn,
        r: &Relay,
        extra: &crate::fast::Extra,
        out: &mut Vec<u8>,
    ) -> Result<RespHead, Fail> {
        let failed = |e: std::io::Error| match e.kind() {
            std::io::ErrorKind::TimedOut => TIMED_OUT,
            _ => upstream_err(),
        };
        let mut sent = 0;
        while sent < r.head.len() {
            let step = conn.stream.write(&r.head[sent..]);
            match conn.pace.run(self.read_idle, step).await {
                Ok(0) => return Err(upstream_err()),
                Ok(n) => sent += n,
                Err(e) => return Err(failed(e)),
            }
        }
        let start = out.len();
        loop {
            if conn.buf.capacity() - conn.buf.len() < 1024 {
                conn.buf.reserve(8 * 1024);
            }
            let step = conn.stream.read_buf(&mut conn.buf);
            match conn.pace.run(self.read_idle, step).await {
                Ok(0) => return Err(upstream_err()),
                Ok(_) => {}
                Err(e) => return Err(failed(e)),
            }
            loop {
                let (head_only, server) = (r.head_only, r.server_header);
                match response_head::<F>(&conn.buf, out, head_only, server, false, extra) {
                    // the client is not told, as on the full pipeline
                    RespParse::Head(h) if h.status < 200 => {
                        out.truncate(start);
                        conn.buf.advance(h.len);
                        if conn.buf.is_empty() {
                            break;
                        }
                    }
                    RespParse::Head(h) => return Ok(h),
                    RespParse::Partial if conn.buf.len() <= MAX_RESP_HEAD => break,
                    RespParse::Bad | RespParse::Partial => return Err(upstream_err()),
                }
            }
        }
    }

    /// Read more of a response body, of which `left` bytes are missing. 0 at its end.
    async fn more(&self, conn: &mut UpConn, left: u64) -> Result<usize, Fail> {
        // what is left in there is an unfinished part of the framing at most
        conn.buf.reserve(left.min(RELAY_CHUNK as u64) as usize);
        let step = conn.stream.read_buf(&mut conn.buf);
        conn.pace
            .run(self.read_idle, step)
            .await
            .map_err(|_| Fail::Late)
    }
}
