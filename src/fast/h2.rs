//! HTTP/2 on the fast lane (RFC 9113).
//!
//! One task owns the connection: it reads frames, answers cached files inline from
//! prebuilt header blocks and writes everything a burst of frames produced with a single
//! TLS write. A file response that fits the peer's flow-control windows needs no stream
//! state at all. Requests the fast lane cannot answer run on the full pipeline in their
//! own task and stream their response back through this connection, with flow control
//! and back-pressure in both directions.
//!
//! Limits are fixed and small, and every flood the protocol allows (resets, pings,
//! settings, empty frames, header continuations) is counted and ends the connection.

use super::hpack::{self, Decoder, Fields};
use super::{ConnCx, FastIo, files};
use crate::config::build::ListenerKind;
use bytes::{Buf, Bytes, BytesMut};
use http_body_util::BodyExt;
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{Notify, mpsc};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
/// Largest frame we accept (the protocol default, which we never raise).
const MAX_FRAME: usize = 16384;
const MAX_STREAMS: usize = 128;
const MAX_HEADER_LIST: usize = 64 * 1024;
const HEADER_TABLE: usize = 4096;
const DEFAULT_WINDOW: i64 = 65535;
const MAX_WINDOW: i64 = 0x7fff_ffff;
/// Connection-level receive window. Per-stream windows stay at the default and are only
/// refilled as the request body is consumed, which is what bounds memory.
const CONN_WINDOW: i64 = 1 << 20;
/// Bodies up to this size are written with their headers when the windows allow.
const INLINE_BODY: usize = 64 * 1024;
/// Stop producing output and write once this much is pending.
const WBUF_HIGH: usize = 256 * 1024;
/// A response task pauses while this much of its stream is waiting for the client.
const STREAM_BUFFER: usize = 256 * 1024;
/// A request body with a declared length up to this is received and checked in full
/// before the request runs, so a handler or upstream never sees one that is malformed.
const HOLD_BODY: u64 = 16 * 1024;
/// Pieces of request bodies that may wait for their handlers on one connection. The flow
/// control window counts bytes, and a piece of one byte costs far more than that.
const MAX_PARTS: usize = 16 * 1024;
/// How much of a request body is still accepted after its response is complete.
const DRAIN_LIMIT: usize = 256 * 1024;
/// Control frames allowed per second before the connection is closed.
const CONTROL_BUDGET: u32 = 1000;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const END_STREAM: u8 = 0x1;
const ACK: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;
const HAS_PRIORITY: u8 = 0x20;

const NO_ERROR: u32 = 0;
const PROTOCOL_ERROR: u32 = 1;
const INTERNAL_ERROR: u32 = 2;
const FLOW_CONTROL_ERROR: u32 = 3;
const STREAM_CLOSED: u32 = 5;
const FRAME_SIZE_ERROR: u32 = 6;
const REFUSED_STREAM: u32 = 7;
const COMPRESSION_ERROR: u32 = 9;
const CANCEL: u32 = 8;
const ENHANCE_YOUR_CALM: u32 = 0xb;

/// Shared between a response task and the connection, for back-pressure and cancellation.
struct Shared {
    queued: AtomicUsize,
    closed: AtomicBool,
    notify: Notify,
}

struct Stream {
    send_win: i64,
    out: VecDeque<Bytes>,
    out_end: bool,
    end_sent: bool,
    trailers: Option<Vec<u8>>,
    ready: bool,
    /// Where request body data goes. None once the request is complete (or had no body).
    body_tx: Option<mpsc::UnboundedSender<Part>>,
    body_left: Option<u64>,
    recv_win: i64,
    recv_unacked: u32,
    remote_closed: bool,
    shared: Option<Arc<Shared>>,
    /// A request waiting for the rest of its body before it runs.
    held: Option<Box<Held>>,
    /// The body of a held request so far.
    hold: Vec<u8>,
    /// When a held request's body last moved.
    body_at: Option<Instant>,
    /// The response is complete: the rest of the request body is read and discarded.
    draining: bool,
    drained: usize,
    /// The handler task of a bridged request, stopped when the stream goes away.
    task: Option<tokio::task::AbortHandle>,
}

/// A piece of a request body on its way to the full pipeline.
enum Part {
    Data(Bytes),
    Trailers(http::HeaderMap),
    End,
}

struct Held {
    req: http::Request<ChanBody>,
    rt: crate::server::LocalRt,
    head_only: bool,
}

impl Stream {
    fn new(send_win: i64) -> Stream {
        Stream {
            send_win,
            out: VecDeque::new(),
            out_end: false,
            end_sent: false,
            trailers: None,
            ready: false,
            body_tx: None,
            body_left: None,
            recv_win: DEFAULT_WINDOW,
            recv_unacked: 0,
            remote_closed: true,
            shared: None,
            held: None,
            hold: Vec::new(),
            body_at: None,
            draining: false,
            drained: 0,
            task: None,
        }
    }
}

/// Messages from response tasks to their connection.
enum Ev {
    Head { id: u32, block: Vec<u8>, end: bool },
    Data { id: u32, data: Bytes },
    Trailers { id: u32, block: Vec<u8> },
    End { id: u32 },
    Reset { id: u32 },
    Consumed { id: u32, n: u32 },
}

fn frame_head(out: &mut Vec<u8>, len: usize, ty: u8, flags: u8, id: u32) {
    out.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, ty, flags]);
    out.extend_from_slice(&id.to_be_bytes());
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

struct Conn<'a> {
    /// The clock as last read: once per round of frames and once per answered request.
    now: Instant,
    cx: &'a ConnCx<'a>,
    local: SocketAddr,
    wbuf: Vec<u8>,
    dec: Decoder,
    fields: Fields,
    streams: HashMap<u32, Stream, ahash::RandomState>,
    ready: VecDeque<u32>,
    bridged: usize,
    last_id: u32,
    conn_send: i64,
    conn_recv: i64,
    conn_recv_unacked: u32,
    peer_initial: i64,
    peer_max_frame: usize,
    /// A header block still waiting for CONTINUATION frames: stream, END_STREAM, bytes.
    cont: Option<(u32, bool, Vec<u8>)>,
    goaway_sent: bool,
    peer_goaway: bool,
    ev_tx: mpsc::UnboundedSender<Ev>,
    control_at: Instant,
    control_n: u32,
    /// Resets sent since the last frame was handled.
    provoked: u32,
    /// How many requests are held back waiting for their body.
    held_n: usize,
    /// Pieces of request bodies that no handler has taken yet, of all streams together.
    parts: Arc<AtomicUsize>,
    /// Streams opened lately, and streams we reset lately. Finished streams keep no
    /// state, so these tell a frame for a closed stream from one for a stream that never
    /// existed, and frames that were already in flight when we reset from misbehaviour.
    opened: [u32; 32],
    opened_at: usize,
    resets: [u32; 16],
    resets_at: usize,
}

/// A connection error: the code to send in GOAWAY.
type Fatal = u32;

impl<'a> Conn<'a> {
    fn rst(&mut self, id: u32, code: u32) {
        // A reset the client provoked frees its stream slot like one it sent, so it draws
        // on the same budget (the frame loop checks it).
        self.provoked += 1;
        self.rst_ours(id, code);
    }

    /// Reset a stream for a reason on our side (a handler failed, a body timed out). It
    /// is not the client's doing, so it does not count against the client.
    fn rst_ours(&mut self, id: u32, code: u32) {
        self.resets[self.resets_at % 16] = id;
        self.resets_at += 1;
        frame_head(&mut self.wbuf, 4, RST_STREAM, 0, id);
        self.wbuf.extend_from_slice(&code.to_be_bytes());
    }

    fn window_update(&mut self, id: u32, n: u32) {
        frame_head(&mut self.wbuf, 4, WINDOW_UPDATE, 0, id);
        self.wbuf.extend_from_slice(&n.to_be_bytes());
    }

    fn goaway(&mut self, code: u32) {
        if !self.goaway_sent {
            self.goaway_sent = true;
            frame_head(&mut self.wbuf, 8, GOAWAY, 0, 0);
            self.wbuf.extend_from_slice(&self.last_id.to_be_bytes());
            self.wbuf.extend_from_slice(&code.to_be_bytes());
        }
    }

    /// Count a frame that costs the peer nothing to send. Too many per second is abuse
    /// (rapid reset, ping and settings floods, empty frames).
    fn control(&mut self) -> Result<(), Fatal> {
        self.control_n += 1;
        if self.control_n > CONTROL_BUDGET {
            let now = Instant::now();
            if now.duration_since(self.control_at) < Duration::from_secs(1) {
                return Err(ENHANCE_YOUR_CALM);
            }
            self.control_at = now;
            self.control_n = 0;
        }
        Ok(())
    }

    fn drop_stream(&mut self, id: u32) {
        let Some(s) = self.streams.remove(&id) else {
            return;
        };
        self.held_n -= s.held.is_some() as usize;
        // a handler still waiting on an upstream must not outlive its stream
        if let Some(t) = &s.task {
            t.abort();
        }
        if let Some(sh) = s.shared {
            self.bridged -= 1;
            sh.closed.store(true, Ordering::Relaxed);
            sh.notify.notify_one();
        }
    }

    fn mark_ready(&mut self, id: u32) {
        if let Some(s) = self.streams.get_mut(&id)
            && !s.ready
        {
            s.ready = true;
            self.ready.push_back(id);
        }
    }

    /// Write a header block as HEADERS plus CONTINUATION frames.
    fn write_headers(&mut self, id: u32, block: &[u8], end_stream: bool) {
        let mut chunks = block.chunks(self.peer_max_frame.max(1)).peekable();
        let mut first = true;
        if block.is_empty() {
            frame_head(
                &mut self.wbuf,
                0,
                HEADERS,
                END_HEADERS | if end_stream { END_STREAM } else { 0 },
                id,
            );
            return;
        }
        while let Some(c) = chunks.next() {
            let mut flags = 0;
            if chunks.peek().is_none() {
                flags |= END_HEADERS;
            }
            if first && end_stream {
                flags |= END_STREAM;
            }
            let ty = if first { HEADERS } else { CONTINUATION };
            frame_head(&mut self.wbuf, c.len(), ty, flags, id);
            self.wbuf.extend_from_slice(c);
            first = false;
        }
    }

    /// Handle one frame from `rbuf` if a whole one is there.
    fn next_frame(&mut self, rbuf: &mut BytesMut) -> Result<bool, Fatal> {
        if rbuf.len() < 9 {
            return Ok(false);
        }
        let len = ((rbuf[0] as usize) << 16) | ((rbuf[1] as usize) << 8) | rbuf[2] as usize;
        let (ty, flags) = (rbuf[3], rbuf[4]);
        let id = be32(&rbuf[5..9]) & 0x7fff_ffff;
        if len > MAX_FRAME {
            return Err(FRAME_SIZE_ERROR);
        }
        if rbuf.len() < 9 + len {
            return Ok(false);
        }
        if let Some((cid, _, _)) = &self.cont
            && (ty != CONTINUATION || id != *cid)
        {
            return Err(PROTOCOL_ERROR);
        }
        let mut r = self.frame(ty, flags, id, &rbuf[9..9 + len]);
        while self.provoked > 0 && r.is_ok() {
            self.provoked -= 1;
            r = self.control();
        }
        self.provoked = 0;
        rbuf.advance(9 + len);
        r.map(|_| true)
    }

    fn frame(&mut self, ty: u8, flags: u8, id: u32, p: &[u8]) -> Result<(), Fatal> {
        match ty {
            DATA => self.on_data(flags, id, p),
            HEADERS => {
                if id == 0 || id.is_multiple_of(2) {
                    return Err(PROTOCOL_ERROR);
                }
                let mut p = p;
                if flags & PADDED != 0 {
                    let (&pad, rest) = p.split_first().ok_or(FRAME_SIZE_ERROR)?;
                    if pad as usize > rest.len() {
                        return Err(PROTOCOL_ERROR);
                    }
                    p = &rest[..rest.len() - pad as usize];
                }
                if flags & HAS_PRIORITY != 0 {
                    if p.len() < 5 {
                        return Err(FRAME_SIZE_ERROR);
                    }
                    if be32(p) & 0x7fff_ffff == id {
                        return Err(PROTOCOL_ERROR);
                    }
                    p = &p[5..];
                }
                let end_stream = flags & END_STREAM != 0;
                if flags & END_HEADERS != 0 {
                    self.on_headers(id, p, end_stream)
                } else {
                    self.cont = Some((id, end_stream, p.to_vec()));
                    Ok(())
                }
            }
            CONTINUATION => {
                let Some((cid, end_stream, mut block)) = self.cont.take() else {
                    return Err(PROTOCOL_ERROR);
                };
                if block.len() + p.len() > MAX_HEADER_LIST {
                    return Err(ENHANCE_YOUR_CALM);
                }
                if p.is_empty() {
                    self.control()?;
                }
                block.extend_from_slice(p);
                if flags & END_HEADERS != 0 {
                    self.on_headers(cid, &block, end_stream)
                } else {
                    self.cont = Some((cid, end_stream, block));
                    Ok(())
                }
            }
            PRIORITY => {
                if id == 0 {
                    return Err(PROTOCOL_ERROR);
                }
                if p.len() != 5 {
                    return Err(FRAME_SIZE_ERROR);
                }
                if be32(p) & 0x7fff_ffff == id {
                    return Err(PROTOCOL_ERROR);
                }
                self.control()
            }
            RST_STREAM => {
                if p.len() != 4 {
                    return Err(FRAME_SIZE_ERROR);
                }
                if id == 0 || id > self.last_id {
                    return Err(PROTOCOL_ERROR);
                }
                self.control()?;
                self.drop_stream(id);
                Ok(())
            }
            SETTINGS => self.on_settings(flags, id, p),
            PUSH_PROMISE => Err(PROTOCOL_ERROR),
            PING => {
                if id != 0 {
                    return Err(PROTOCOL_ERROR);
                }
                if p.len() != 8 {
                    return Err(FRAME_SIZE_ERROR);
                }
                if flags & ACK == 0 {
                    self.control()?;
                    frame_head(&mut self.wbuf, 8, PING, ACK, 0);
                    self.wbuf.extend_from_slice(p);
                }
                Ok(())
            }
            GOAWAY => {
                if id != 0 {
                    return Err(PROTOCOL_ERROR);
                }
                if p.len() < 8 {
                    return Err(FRAME_SIZE_ERROR);
                }
                self.peer_goaway = true;
                Ok(())
            }
            WINDOW_UPDATE => {
                if p.len() != 4 {
                    return Err(FRAME_SIZE_ERROR);
                }
                let inc = (be32(p) & 0x7fff_ffff) as i64;
                if id == 0 {
                    if inc == 0 {
                        return Err(PROTOCOL_ERROR);
                    }
                    self.conn_send += inc;
                    if self.conn_send > MAX_WINDOW {
                        return Err(FLOW_CONTROL_ERROR);
                    }
                    // every stream that was waiting on the connection window may continue
                    let waiting: Vec<u32> = self
                        .streams
                        .iter()
                        .filter(|(_, s)| !s.ready && (!s.out.is_empty()))
                        .map(|(id, _)| *id)
                        .collect();
                    for id in waiting {
                        self.mark_ready(id);
                    }
                    return Ok(());
                }
                if id > self.last_id {
                    return Err(PROTOCOL_ERROR);
                }
                if inc == 0 {
                    self.control()?;
                    self.rst(id, PROTOCOL_ERROR);
                    self.drop_stream(id);
                    return Ok(());
                }
                let Some(s) = self.streams.get_mut(&id) else {
                    return Ok(());
                };
                s.send_win += inc;
                if s.send_win > MAX_WINDOW {
                    self.rst(id, FLOW_CONTROL_ERROR);
                    self.drop_stream(id);
                    return Ok(());
                }
                self.mark_ready(id);
                Ok(())
            }
            // unknown frame types are ignored (RFC 9113 section 4.1)
            _ => self.control(),
        }
    }

    fn on_settings(&mut self, flags: u8, id: u32, p: &[u8]) -> Result<(), Fatal> {
        if id != 0 {
            return Err(PROTOCOL_ERROR);
        }
        if flags & ACK != 0 {
            return if p.is_empty() {
                Ok(())
            } else {
                Err(FRAME_SIZE_ERROR)
            };
        }
        if !p.len().is_multiple_of(6) {
            return Err(FRAME_SIZE_ERROR);
        }
        self.control()?;
        for s in p.as_chunks::<6>().0 {
            let key = u16::from_be_bytes([s[0], s[1]]);
            let val = be32(&s[2..]);
            match key {
                2 if val > 1 => return Err(PROTOCOL_ERROR),
                4 => {
                    if val as i64 > MAX_WINDOW {
                        return Err(FLOW_CONTROL_ERROR);
                    }
                    let delta = val as i64 - self.peer_initial;
                    self.peer_initial = val as i64;
                    let mut grown = Vec::new();
                    for (id, st) in self.streams.iter_mut() {
                        st.send_win += delta;
                        if st.send_win > MAX_WINDOW {
                            return Err(FLOW_CONTROL_ERROR);
                        }
                        if delta > 0 && !st.out.is_empty() {
                            grown.push(*id);
                        }
                    }
                    for id in grown {
                        self.mark_ready(id);
                    }
                }
                5 => {
                    if !(16384..=16_777_215).contains(&val) {
                        return Err(PROTOCOL_ERROR);
                    }
                    self.peer_max_frame = val as usize;
                }
                _ => {}
            }
        }
        frame_head(&mut self.wbuf, 0, SETTINGS, ACK, 0);
        Ok(())
    }

    fn on_data(&mut self, flags: u8, id: u32, p: &[u8]) -> Result<(), Fatal> {
        if id == 0 || id > self.last_id {
            return Err(PROTOCOL_ERROR);
        }
        // the whole payload, padding included, counts against flow control
        let total = p.len() as u32;
        self.conn_recv -= total as i64;
        if self.conn_recv < 0 {
            return Err(FLOW_CONTROL_ERROR);
        }
        self.conn_recv_unacked += total;
        if self.conn_recv_unacked as i64 >= CONN_WINDOW / 2 {
            let n = self.conn_recv_unacked;
            self.window_update(0, n);
            self.conn_recv += n as i64;
            self.conn_recv_unacked = 0;
        }
        let mut data = p;
        if flags & PADDED != 0 {
            let (&pad, rest) = p.split_first().ok_or(FRAME_SIZE_ERROR)?;
            if pad as usize > rest.len() {
                return Err(PROTOCOL_ERROR);
            }
            data = &rest[..rest.len() - pad as usize];
        }
        let end = flags & END_STREAM != 0;
        if data.is_empty() && !end {
            self.control()?;
        }
        let Some(s) = self.streams.get_mut(&id) else {
            // already closed: the peer may not have seen our reset yet
            self.control()?;
            self.rst(id, STREAM_CLOSED);
            return Ok(());
        };
        if s.remote_closed || (s.body_tx.is_none() && !s.draining) {
            self.rst(id, STREAM_CLOSED);
            self.drop_stream(id);
            return Ok(());
        }
        s.recv_win -= total as i64;
        let mut bad = if s.recv_win < 0 {
            Some(FLOW_CONTROL_ERROR)
        } else {
            None
        };
        if let Some(left) = &mut s.body_left {
            if data.len() as u64 > *left {
                bad = bad.or(Some(PROTOCOL_ERROR));
            } else {
                *left -= data.len() as u64;
                if end && *left != 0 {
                    bad = bad.or(Some(PROTOCOL_ERROR));
                }
            }
        }
        if s.draining {
            s.drained += total as usize;
            if s.drained > DRAIN_LIMIT {
                bad = bad.or(Some(NO_ERROR));
            }
        }
        if let Some(code) = bad {
            // a body that disagrees with its declared length must never reach an upstream
            self.rst(id, code);
            self.drop_stream(id);
            return Ok(());
        }
        let mut refill = 0;
        if s.draining {
            // nobody reads this body: hand the window straight back
            s.recv_win += total as i64;
            refill = total;
        } else {
            // padding is consumed here and now
            s.recv_unacked += total - data.len() as u32;
            if s.recv_unacked as i64 >= DEFAULT_WINDOW / 2 {
                refill = s.recv_unacked;
                s.recv_win += refill as i64;
                s.recv_unacked = 0;
            }
            // only real body bytes count as progress, not empty or padded frames
            if s.held.is_some() && !data.is_empty() {
                s.body_at = Some(self.now);
            }
            if s.held.is_some() {
                // in one piece: a frame may carry a single byte
                s.hold.extend_from_slice(data);
            } else if !data.is_empty()
                && let Some(tx) = &s.body_tx
            {
                if self.parts.fetch_add(1, Ordering::Relaxed) >= MAX_PARTS {
                    self.parts.fetch_sub(1, Ordering::Relaxed);
                    self.rst(id, ENHANCE_YOUR_CALM);
                    self.drop_stream(id);
                    return Ok(());
                }
                let _ = tx.send(Part::Data(Bytes::copy_from_slice(data)));
            }
        }
        let mut run = None;
        if end {
            if let Some(tx) = s.body_tx.take() {
                if !s.hold.is_empty() {
                    self.parts.fetch_add(1, Ordering::Relaxed);
                    let _ = tx.send(Part::Data(std::mem::take(&mut s.hold).into()));
                }
                let _ = tx.send(Part::End);
            }
            s.remote_closed = true;
            run = s.held.take();
            self.held_n -= run.is_some() as usize;
            if s.end_sent {
                self.drop_stream(id);
            }
        } else if refill > 0 {
            self.window_update(id, refill);
        }
        if let Some(h) = run {
            self.dispatch(id, *h);
        }
        Ok(())
    }

    fn on_headers(&mut self, id: u32, block: &[u8], end_stream: bool) -> Result<(), Fatal> {
        let mut fields = std::mem::take(&mut self.fields);
        fields.clear();
        // always decode: the compression state must follow even for refused streams
        let r = match self.dec.decode(block, &mut fields) {
            Ok(()) => self.request(id, &fields, end_stream),
            Err(_) => Err(COMPRESSION_ERROR),
        };
        self.fields = fields;
        r
    }

    fn request(&mut self, id: u32, fields: &Fields, end_stream: bool) -> Result<(), Fatal> {
        if id <= self.last_id {
            // trailers of a request in progress
            let Some(s) = self.streams.get_mut(&id) else {
                return if self.resets.contains(&id) {
                    // sent before the peer saw our reset
                    Ok(())
                } else if self.opened.contains(&id) {
                    Err(STREAM_CLOSED)
                } else {
                    Err(PROTOCOL_ERROR)
                };
            };
            if s.remote_closed {
                self.rst(id, STREAM_CLOSED);
                self.drop_stream(id);
                return Ok(());
            }
            if !end_stream {
                self.rst(id, PROTOCOL_ERROR);
                self.drop_stream(id);
                return Ok(());
            }
            if s.body_left.is_some_and(|l| l != 0) {
                self.rst(id, PROTOCOL_ERROR);
                self.drop_stream(id);
                return Ok(());
            }
            let mut trailers = http::HeaderMap::new();
            for (n, v) in fields.iter() {
                // pseudo-header fields are not allowed in trailers
                let (Ok(n), Ok(v)) = (
                    http::HeaderName::from_bytes(n),
                    http::HeaderValue::from_bytes(v),
                ) else {
                    self.rst(id, PROTOCOL_ERROR);
                    self.drop_stream(id);
                    return Ok(());
                };
                trailers.append(n, v);
            }
            if let Some(tx) = s.body_tx.take() {
                if !s.hold.is_empty() {
                    self.parts.fetch_add(1, Ordering::Relaxed);
                    let _ = tx.send(Part::Data(std::mem::take(&mut s.hold).into()));
                }
                let _ = tx.send(if trailers.is_empty() {
                    Part::End
                } else {
                    Part::Trailers(trailers)
                });
            }
            s.remote_closed = true;
            let run = s.held.take();
            self.held_n -= run.is_some() as usize;
            if s.end_sent {
                self.drop_stream(id);
            }
            if let Some(h) = run {
                self.dispatch(id, *h);
            }
            return Ok(());
        }
        self.last_id = id;
        self.opened[self.opened_at % 32] = id;
        self.opened_at += 1;
        if self.goaway_sent || self.peer_goaway {
            return Ok(());
        }
        if self.streams.len() >= MAX_STREAMS {
            self.control()?;
            self.rst(id, REFUSED_STREAM);
            return Ok(());
        }

        let mut method: Option<&[u8]> = None;
        let mut scheme: Option<&[u8]> = None;
        let mut authority: Option<&[u8]> = None;
        let mut path: Option<&[u8]> = None;
        let mut host: Option<&[u8]> = None;
        let mut q = files::Query {
            path: "",
            head_only: false,
            if_none_match: None,
            if_modified_since: None,
            accept_encoding: None,
        };
        let mut plain = true;
        let mut user_agent: &[u8] = b"";
        let mut referer: &[u8] = b"";
        let mut length: Option<u64> = None;
        let mut regular = false;
        let mut malformed = false;
        for (n, v) in fields.iter() {
            if v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0)) {
                malformed = true;
            }
            if n.first() == Some(&b':') {
                let slot = match n {
                    b":method" => &mut method,
                    b":scheme" => &mut scheme,
                    b":authority" => &mut authority,
                    b":path" => &mut path,
                    _ => {
                        malformed = true;
                        continue;
                    }
                };
                if regular || slot.is_some() {
                    malformed = true;
                }
                *slot = Some(v);
                continue;
            }
            regular = true;
            if n.is_empty() || n.iter().any(|b| b.is_ascii_uppercase()) {
                malformed = true;
            }
            match n {
                b"host" => {
                    if host.is_some() {
                        malformed = true;
                    }
                    host = Some(v);
                }
                b"connection" | b"keep-alive" | b"proxy-connection" | b"transfer-encoding"
                | b"upgrade" => malformed = true,
                b"te" if v != b"trailers" => malformed = true,
                b"if-none-match" => q.if_none_match = Some(v),
                b"if-modified-since" => q.if_modified_since = Some(v),
                b"accept-encoding" => q.accept_encoding = Some(v),
                b"range" | b"if-range" | b"if-match" | b"if-unmodified-since" => plain = false,
                b"user-agent" => user_agent = v,
                b"referer" => referer = v,
                b"content-length" => {
                    // digits only: `parse` alone would take `+5`, which others read differently
                    let n = std::str::from_utf8(v)
                        .ok()
                        .filter(|s| s.bytes().all(|b| b.is_ascii_digit()))
                        .and_then(|s| s.parse::<u64>().ok());
                    match (n, length) {
                        (Some(n), None) => length = Some(n),
                        (Some(n), Some(l)) if n == l => {}
                        _ => malformed = true,
                    }
                }
                _ => {}
            }
        }
        let (Some(method), Some(scheme), Some(path)) = (method, scheme, path) else {
            self.rst(id, PROTOCOL_ERROR);
            return Ok(());
        };
        if malformed
            || path.first() != Some(&b'/')
            || method == b"CONNECT"
            || (end_stream && length.is_some_and(|l| l != 0))
        {
            self.rst(id, PROTOCOL_ERROR);
            return Ok(());
        }
        // One name per request. A Host that disagrees with :authority would let routing and
        // the upstream see different sites, and userinfo has no business here.
        if let (Some(a), Some(h)) = (authority, host)
            && !a.eq_ignore_ascii_case(h)
        {
            self.rst(id, PROTOCOL_ERROR);
            return Ok(());
        }
        let authority = authority.or(host).unwrap_or(b"");
        if authority.iter().any(|b| b"@/?#\\".contains(b)) {
            self.rst(id, PROTOCOL_ERROR);
            return Ok(());
        }

        let rt = self.cx.server.local_runtime();
        // cached files are answered right here
        q.head_only = method == b"HEAD";
        let mut lower = [0u8; 255];
        if plain
            && end_stream
            && (q.head_only || method == b"GET")
            && let Ok(p) = std::str::from_utf8(path)
            && let Some(h) = super::route_host(authority, &mut lower)
            && let Some(ListenerKind::Http(router)) =
                rt.listeners.get(&self.cx.key).map(|l| &l.kind)
            && let Some(site) = router.route(h)
            && let Some(plan) = &site.fast
            && let super::Serve::Files(files) = &plan.serve
            && let client = super::client_of(&rt, self.cx.remote.ip(), fields.iter())
            && plan
                .gate
                .passes(p, user_agent, client, false, fields.iter())
        {
            q.path = p.split('?').next().unwrap_or("/");
            let start = self.now;
            let server_header = rt.global.server_header;
            if let Some((status, size)) = files::lookup(files, &q, start, |hit| {
                let seen = (hit.status, hit.length);
                self.file_response(id, hit, server_header, start);
                seen
            }) {
                self.now = Instant::now();
                site.stats
                    .observe(status, self.now.duration_since(start).as_secs_f64());
                plan.gate.count(client, status);
                if let Some(l) = &site.log {
                    super::log(
                        l,
                        super::Line {
                            remote: self.cx.remote.ip(),
                            client,
                            method: if q.head_only { "HEAD" } else { "GET" },
                            host: h,
                            uri: p,
                            proto: "HTTP/2.0",
                            status,
                            size,
                            started: start,
                            user_agent,
                            referer,
                            upstream: None,
                        },
                    );
                }
                return Ok(());
            }
        }
        self.bridge(
            id, rt, fields, method, scheme, authority, path, end_stream, length,
        );
        Ok(())
    }

    /// Answer from the file cache: one HEADERS frame built from prepared fragments and,
    /// when the windows allow, the body right behind it.
    fn file_response(&mut self, id: u32, hit: files::Hit, server_header: bool, now: Instant) {
        let at = self.wbuf.len();
        self.wbuf.extend_from_slice(&[0; 9]);
        hpack::put_status(&mut self.wbuf, hit.status);
        if server_header {
            hpack::put_named(&mut self.wbuf, hpack::SERVER, b"nginr");
        }
        hpack::put_named(&mut self.wbuf, hpack::DATE, &super::date_at(now));
        self.wbuf.extend_from_slice(hit.common_h2);
        self.wbuf.extend_from_slice(hit.head_h2);
        self.wbuf.extend_from_slice(hit.extra_h2);
        let len = self.wbuf.len() - at - 9;
        if len > self.peer_max_frame {
            // a very long configured header: split the block over CONTINUATION frames
            let block = self.wbuf.split_off(at + 9);
            self.wbuf.truncate(at);
            self.write_headers(id, &block, hit.body.is_none());
        } else {
            let flags = END_HEADERS | if hit.body.is_none() { END_STREAM } else { 0 };
            let mut head = [0u8; 9];
            head[0] = (len >> 16) as u8;
            head[1] = (len >> 8) as u8;
            head[2] = len as u8;
            head[3] = HEADERS;
            head[4] = flags;
            head[5..9].copy_from_slice(&id.to_be_bytes());
            self.wbuf[at..at + 9].copy_from_slice(&head);
        }
        let Some(body) = hit.body else {
            return;
        };
        let n = body.len();
        if n <= INLINE_BODY && n as i64 <= self.conn_send && n as i64 <= self.peer_initial {
            // fits the windows as they are: nothing to remember about this stream
            self.conn_send -= n as i64;
            let mut chunks = body.chunks(self.peer_max_frame).peekable();
            while let Some(c) = chunks.next() {
                let last = chunks.peek().is_none();
                frame_head(
                    &mut self.wbuf,
                    c.len(),
                    DATA,
                    if last { END_STREAM } else { 0 },
                    id,
                );
                self.wbuf.extend_from_slice(c);
            }
            return;
        }
        let mut s = Stream::new(self.peer_initial);
        s.out.push_back(body.clone());
        s.out_end = true;
        self.streams.insert(id, s);
        self.mark_ready(id);
    }

    /// Run the request on the full pipeline in its own task.
    #[allow(clippy::too_many_arguments)]
    fn bridge(
        &mut self,
        id: u32,
        rt: crate::server::LocalRt,
        fields: &Fields,
        method: &[u8],
        scheme: &[u8],
        authority: &[u8],
        path: &[u8],
        end_stream: bool,
        length: Option<u64>,
    ) {
        let mut uri = Vec::with_capacity(scheme.len() + authority.len() + path.len() + 3);
        if !authority.is_empty() {
            uri.extend_from_slice(scheme);
            uri.extend_from_slice(b"://");
            uri.extend_from_slice(authority);
        }
        uri.extend_from_slice(path);
        let mut b = http::Request::builder()
            .method(method)
            .uri(uri.as_slice())
            .version(http::Version::HTTP_2);
        // HTTP/2 may split Cookie into one field per pair. HTTP/1 backends expect one line.
        let mut cookie: Vec<u8> = Vec::new();
        let mut sized = false;
        for (n, v) in fields.iter().filter(|(n, _)| n.first() != Some(&b':')) {
            if n == b"cookie" {
                if !cookie.is_empty() {
                    cookie.extend_from_slice(b"; ");
                }
                cookie.extend_from_slice(v);
                continue;
            }
            // repeated with the same value: one is enough
            if n == b"content-length" && std::mem::replace(&mut sized, true) {
                continue;
            }
            b = b.header(n, v);
        }
        if !cookie.is_empty() {
            b = b.header(http::header::COOKIE, cookie.as_slice());
        }
        let (body_tx, body_rx) = if end_stream {
            (None, None)
        } else {
            let (tx, rx) = mpsc::unbounded_channel();
            (Some(tx), Some(rx))
        };
        let body = ChanBody {
            rx: body_rx,
            ev: self.ev_tx.clone(),
            id,
            parts: self.parts.clone(),
        };
        let Ok(req) = b.body(body) else {
            self.rst(id, PROTOCOL_ERROR);
            return;
        };
        let mut s = Stream::new(self.peer_initial);
        s.body_tx = body_tx;
        s.body_left = length;
        s.remote_closed = end_stream;
        let held = Held {
            req,
            rt,
            head_only: method == b"HEAD",
        };
        if !end_stream && length.is_some_and(|l| l <= HOLD_BODY) {
            s.held = Some(Box::new(held));
            s.body_at = Some(self.now);
            self.held_n += 1;
            self.streams.insert(id, s);
        } else {
            self.streams.insert(id, s);
            self.dispatch(id, held);
        }
    }

    /// Start the handler task for a bridged request.
    fn dispatch(&mut self, id: u32, h: Held) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        let shared = Arc::new(Shared {
            queued: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            notify: Notify::new(),
        });
        s.shared = Some(shared.clone());
        self.bridged += 1;
        let (key, remote, local) = (self.cx.key, self.cx.remote, self.local);
        let ev = self.ev_tx.clone();
        let task = tokio::spawn(async move {
            let resp = crate::server::handler::handle(h.req, h.rt, key, remote, local, true).await;
            respond(resp, id, ev, shared, h.head_only).await;
        });
        if let Some(s) = self.streams.get_mut(&id) {
            s.task = Some(task.abort_handle());
        }
    }

    fn on_event(&mut self, ev: Ev) {
        match ev {
            Ev::Head { id, block, end } => {
                if self.streams.contains_key(&id) {
                    self.write_headers(id, &block, end);
                    if end {
                        self.finish(id);
                    }
                }
            }
            Ev::Data { id, data } => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.out.push_back(data);
                    self.mark_ready(id);
                }
            }
            Ev::Trailers { id, block } => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.trailers = Some(block);
                    s.out_end = true;
                    self.mark_ready(id);
                }
            }
            Ev::End { id } => {
                if let Some(s) = self.streams.get_mut(&id) {
                    s.out_end = true;
                    self.mark_ready(id);
                }
            }
            Ev::Reset { id } => {
                if self.streams.contains_key(&id) {
                    self.rst_ours(id, INTERNAL_ERROR);
                    self.drop_stream(id);
                }
            }
            Ev::Consumed { id, n } => {
                if let Some(s) = self.streams.get_mut(&id)
                    && !s.draining
                {
                    s.recv_unacked += n;
                    if s.recv_unacked as i64 >= DEFAULT_WINDOW / 2 && !s.remote_closed {
                        let n = s.recv_unacked;
                        s.recv_win += n as i64;
                        s.recv_unacked = 0;
                        self.window_update(id, n);
                    }
                }
            }
        }
    }

    /// Our side of the stream is complete.
    fn finish(&mut self, id: u32) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.end_sent = true;
        if s.remote_closed {
            self.drop_stream(id);
            return;
        }
        // Response done before the request body was. Let the client finish (up to a
        // limit) so the rest of its body is still checked, but nobody waits for it.
        s.draining = true;
        s.body_tx = None;
        s.out.clear();
        // body data that was queued and is now discarded still counts against the window:
        // hand it all back so the client is able to finish
        let back = DEFAULT_WINDOW - s.recv_win;
        s.recv_win = DEFAULT_WINDOW;
        s.recv_unacked = 0;
        if let Some(sh) = s.shared.take() {
            self.bridged -= 1;
            sh.closed.store(true, Ordering::Relaxed);
            sh.notify.notify_one();
        }
        if back > 0 {
            self.window_update(id, back as u32);
        }
    }

    /// Move queued response data into the write buffer as far as flow control allows.
    fn pump(&mut self) {
        while let Some(id) = self.ready.pop_front() {
            let Some(s) = self.streams.get_mut(&id) else {
                continue;
            };
            s.ready = false;
            let mut full = false;
            while let Some(front) = s.out.front_mut() {
                let win = self.conn_send.min(s.send_win);
                if win <= 0 {
                    break;
                }
                if self.wbuf.len() >= WBUF_HIGH {
                    full = true;
                    break;
                }
                let n = front.len().min(win as usize).min(self.peer_max_frame);
                let last =
                    n == front.len() && s.out.len() == 1 && s.out_end && s.trailers.is_none();
                frame_head(
                    &mut self.wbuf,
                    n,
                    DATA,
                    if last { END_STREAM } else { 0 },
                    id,
                );
                let front = s.out.front_mut().unwrap();
                self.wbuf.extend_from_slice(&front[..n]);
                front.advance(n);
                if front.is_empty() {
                    s.out.pop_front();
                }
                self.conn_send -= n as i64;
                s.send_win -= n as i64;
                if last {
                    s.end_sent = true;
                }
                if let Some(sh) = &s.shared {
                    let before = sh.queued.fetch_sub(n, Ordering::Relaxed);
                    if before >= STREAM_BUFFER && before - n < STREAM_BUFFER {
                        sh.notify.notify_one();
                    }
                }
            }
            if full {
                s.ready = true;
                self.ready.push_front(id);
                return;
            }
            if s.out.is_empty() && s.out_end {
                if let Some(t) = s.trailers.take() {
                    self.write_headers(id, &t, true);
                } else if !s.end_sent {
                    frame_head(&mut self.wbuf, 0, DATA, END_STREAM, id);
                }
                self.finish(id);
            }
        }
    }
}

/// Request body of a bridged stream: chunks arrive from the connection task, and every
/// chunk taken is reported back so the stream's window is refilled only as fast as the
/// handler reads.
impl Drop for Conn<'_> {
    fn drop(&mut self) {
        // the connection is gone: stop every handler that was still working for it
        for s in self.streams.values() {
            if let Some(t) = &s.task {
                t.abort();
            }
        }
    }
}

struct ChanBody {
    rx: Option<mpsc::UnboundedReceiver<Part>>,
    ev: mpsc::UnboundedSender<Ev>,
    id: u32,
    parts: Arc<AtomicUsize>,
}

impl Drop for ChanBody {
    fn drop(&mut self) {
        let Some(rx) = &mut self.rx else { return };
        rx.close();
        while let Ok(p) = rx.try_recv() {
            if matches!(p, Part::Data(_)) {
                self.parts.fetch_sub(1, Ordering::Relaxed);
            }
        }
    }
}

impl http_body::Body for ChanBody {
    type Data = Bytes;
    type Error = crate::http::BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        let Some(rx) = &mut self.rx else {
            return Poll::Ready(None);
        };
        match rx.poll_recv(cx) {
            Poll::Ready(Some(Part::Data(b))) => {
                self.parts.fetch_sub(1, Ordering::Relaxed);
                let _ = self.ev.send(Ev::Consumed {
                    id: self.id,
                    n: b.len() as u32,
                });
                Poll::Ready(Some(Ok(http_body::Frame::data(b))))
            }
            Poll::Ready(Some(Part::Trailers(t))) => {
                self.rx = None;
                Poll::Ready(Some(Ok(http_body::Frame::trailers(t))))
            }
            Poll::Ready(Some(Part::End)) => {
                self.rx = None;
                Poll::Ready(None)
            }
            Poll::Ready(None) => {
                self.rx = None;
                Poll::Ready(Some(Err("request stream was reset".into())))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn is_end_stream(&self) -> bool {
        self.rx.is_none()
    }
}

/// Send a full-pipeline response back through the connection task.
async fn respond(
    resp: Result<crate::http::Resp, crate::http::Abort>,
    id: u32,
    ev: mpsc::UnboundedSender<Ev>,
    shared: Arc<Shared>,
    head_only: bool,
) {
    let Ok(resp) = resp else {
        let _ = ev.send(Ev::Reset { id });
        return;
    };
    let (parts, mut body) = resp.into_parts();
    let mut block = Vec::with_capacity(256);
    hpack::put_status(&mut block, parts.status.as_u16());
    let mut has_date = false;
    for (n, v) in &parts.headers {
        match n.as_str() {
            // connection-specific fields do not exist in HTTP/2
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            | "te" => continue,
            "date" => has_date = true,
            _ => {}
        }
        hpack::put_field(&mut block, n.as_str(), v.as_bytes());
    }
    if !has_date {
        hpack::put_named(&mut block, hpack::DATE, &super::date_bytes());
    }
    let end = head_only || http_body::Body::is_end_stream(&body);
    if ev.send(Ev::Head { id, block, end }).is_err() || end {
        return;
    }
    loop {
        if shared.closed.load(Ordering::Relaxed) {
            return;
        }
        match body.frame().await {
            None => {
                let _ = ev.send(Ev::End { id });
                return;
            }
            Some(Err(_)) => {
                let _ = ev.send(Ev::Reset { id });
                return;
            }
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    if data.is_empty() {
                        continue;
                    }
                    shared.queued.fetch_add(data.len(), Ordering::Relaxed);
                    if ev.send(Ev::Data { id, data }).is_err() {
                        return;
                    }
                    // wait while the client is slower than the handler
                    while shared.queued.load(Ordering::Relaxed) >= STREAM_BUFFER
                        && !shared.closed.load(Ordering::Relaxed)
                    {
                        shared.notify.notified().await;
                    }
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        let mut block = Vec::with_capacity(128);
                        for (n, v) in &trailers {
                            hpack::put_field(&mut block, n.as_str(), v.as_bytes());
                        }
                        let _ = ev.send(Ev::Trailers { id, block });
                        return;
                    }
                }
            },
        }
    }
}

enum Woke {
    Read,
    Ev(Ev),
    Tick,
    Closed,
}

/// Serve an HTTP/2 connection until it ends.
pub async fn serve<S: FastIo>(io: &mut S, cx: ConnCx<'_>, local: SocketAddr) {
    let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
    let mut c = Conn {
        now: Instant::now(),
        cx: &cx,
        local,
        wbuf: Vec::with_capacity(16 * 1024),
        dec: Decoder::new(HEADER_TABLE, MAX_HEADER_LIST),
        fields: Fields::default(),
        streams: HashMap::default(),
        ready: VecDeque::new(),
        bridged: 0,
        last_id: 0,
        conn_send: DEFAULT_WINDOW,
        conn_recv: CONN_WINDOW,
        conn_recv_unacked: 0,
        peer_initial: DEFAULT_WINDOW,
        peer_max_frame: MAX_FRAME,
        cont: None,
        goaway_sent: false,
        peer_goaway: false,
        ev_tx,
        control_at: Instant::now(),
        control_n: 0,
        provoked: 0,
        held_n: 0,
        parts: Arc::new(AtomicUsize::new(0)),
        opened: [0; 32],
        opened_at: 0,
        resets: [0; 16],
        resets_at: 0,
    };
    let mut rbuf = BytesMut::with_capacity(16 * 1024);
    // our settings: concurrent streams and header list size, then the connection window
    frame_head(&mut c.wbuf, 12, SETTINGS, 0, 0);
    c.wbuf.extend_from_slice(&3u16.to_be_bytes());
    c.wbuf
        .extend_from_slice(&(MAX_STREAMS as u32).to_be_bytes());
    c.wbuf.extend_from_slice(&6u16.to_be_bytes());
    c.wbuf
        .extend_from_slice(&(MAX_HEADER_LIST as u32).to_be_bytes());
    c.window_update(0, (CONN_WINDOW - DEFAULT_WINDOW) as u32);

    let mut preface = true;
    // when a response blocked on the client's flow control window gives up
    let mut stall: Option<Instant> = None;
    // wakes the connection when a held request's body is overdue
    let mut body_timer: Option<Pin<Box<tokio::time::Sleep>>> = None;
    // the deadline of a write that was interrupted to reset an overdue request
    let mut write_until: Option<tokio::time::Instant> = None;
    loop {
        if preface && rbuf.len() >= PREFACE.len() {
            if &rbuf[..PREFACE.len()] != PREFACE {
                return;
            }
            rbuf.advance(PREFACE.len());
            preface = false;
        }
        // one reading of the clock per round, shared by every request in it
        c.now = Instant::now();
        if !preface {
            loop {
                match c.next_frame(&mut rbuf) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(code) => {
                        c.goaway(code);
                        cx.st.park();
                        let rt = cx.server.local_runtime();
                        let w = super::Wr::new(true, &rt.global, cx.w.pace);
                        drop(rt);
                        if super::write_all(io, w, &c.wbuf).await.is_ok() {
                            super::finish(io, w).await;
                        }
                        return;
                    }
                }
                if c.wbuf.len() >= WBUF_HIGH {
                    break;
                }
            }
        }
        while let Ok(ev) = ev_rx.try_recv() {
            c.on_event(ev);
        }
        // the limits of the configuration in force now, so a reload reaches this connection
        let rt = cx.server.local_runtime();
        let w = super::Wr::new(true, &rt.global, cx.w.pace);
        // A request held back until its body is complete must keep receiving it: the
        // `read_body` timeout applies here as it does to a body a handler reads. Pings
        // keep the connection alive, not a body that stopped.
        let mut body_due: Option<Instant> = None;
        if c.held_n > 0 {
            let limit = rt.global.read_body_timeout;
            let mut late: Vec<u32> = Vec::new();
            for (id, s) in &c.streams {
                if let (Some(_), Some(at)) = (&s.held, s.body_at) {
                    let due = at + limit;
                    if due <= c.now {
                        late.push(*id);
                    } else if body_due.is_none_or(|d| due < d) {
                        body_due = Some(due);
                    }
                }
            }
            for id in late {
                c.rst_ours(id, CANCEL);
                c.drop_stream(id);
            }
        }
        match (body_due, &mut body_timer) {
            (Some(due), Some(t)) => t.as_mut().reset(due.into()),
            (Some(due), None) => body_timer = Some(Box::pin(tokio::time::sleep_until(due.into()))),
            _ => {}
        }
        let before = c.wbuf.len();
        c.pump();
        let progressed = c.wbuf.len() > before;
        if cx.st.closing() && !c.goaway_sent {
            c.goaway(NO_ERROR);
        }
        if !c.wbuf.is_empty() {
            // bounded by the write timeout alone, not by the idle deadline set earlier
            cx.st.park();
            // A client that reads slowly must not keep a held request past its body
            // deadline, so the write also watches that timer. When it fires the bytes
            // already sent are dropped from the buffer and the loop runs again: the reset
            // goes after the frames still queued, and the write keeps its own deadline.
            let mut wr = super::write_all(io, w, &c.wbuf).resume(write_until.take());
            let done = poll_fn(|pcx| {
                if let Poll::Ready(r) = Pin::new(&mut wr).poll(pcx) {
                    return Poll::Ready(Some(r));
                }
                if body_due.is_some()
                    && let Some(t) = &mut body_timer
                    && t.as_mut().poll(pcx).is_ready()
                {
                    return Poll::Ready(None);
                }
                Poll::Pending
            })
            .await;
            match done {
                Some(Ok(())) => {}
                Some(Err(_)) => return,
                None => {
                    let sent = wr.written();
                    write_until = wr.deadline();
                    c.wbuf.drain(..sent);
                    c.now = Instant::now();
                    continue;
                }
            }
            c.wbuf.clear();
            if c.wbuf.capacity() > 2 * WBUF_HIGH {
                c.wbuf = Vec::with_capacity(16 * 1024);
            }
        }
        if (c.goaway_sent || c.peer_goaway) && c.streams.is_empty() {
            cx.st.park();
            super::finish(io, w).await;
            return;
        }
        // Idle connections and stalled downloads time out. A request running on the full
        // pipeline may legitimately take long, so it holds the deadline off.
        if c.bridged == 0 {
            stall = None;
            // the clock was read while answering, unless a write had to wait since
            if w.pace.take_waited() {
                c.now = Instant::now();
            }
            cx.st.set(c.now + rt.global.idle_timeout);
        } else if c.streams.values().any(|s| !s.out.is_empty()) {
            // a bridged response is waiting for the client to open its window: that
            // wait is the client's, and it is bounded
            if progressed || stall.is_none() {
                stall = Some(Instant::now() + rt.global.idle_timeout);
            }
            cx.st.set(stall.unwrap());
        } else {
            stall = None;
            cx.st.park();
        }
        drop(rt);
        // more to do without new input: output still queued, or frames still buffered
        let busy = !c.ready.is_empty()
            || (!preface && rbuf.len() >= 9 && {
                let len = ((rbuf[0] as usize) << 16) | ((rbuf[1] as usize) << 8) | rbuf[2] as usize;
                rbuf.len() >= 9 + len
            });
        let watch_close = !c.goaway_sent;
        let woke = poll_fn(|pcx| {
            if watch_close && cx.st.closing() {
                return Poll::Ready(Woke::Tick);
            }
            if let Poll::Ready(Some(ev)) = ev_rx.poll_recv(pcx) {
                return Poll::Ready(Woke::Ev(ev));
            }
            if body_due.is_some()
                && let Some(t) = &mut body_timer
                && t.as_mut().poll(pcx).is_ready()
            {
                return Poll::Ready(Woke::Tick);
            }
            if rbuf.capacity() - rbuf.len() < 4096 {
                rbuf.reserve(16 * 1024);
            }
            match tokio_util::io::poll_read_buf(Pin::new(&mut *io), pcx, &mut rbuf) {
                Poll::Ready(Ok(n)) if n > 0 => Poll::Ready(Woke::Read),
                Poll::Ready(_) => Poll::Ready(Woke::Closed),
                Poll::Pending if busy => Poll::Ready(Woke::Tick),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        match woke {
            Woke::Read | Woke::Tick => {}
            Woke::Ev(ev) => c.on_event(ev),
            Woke::Closed => return,
        }
    }
}
