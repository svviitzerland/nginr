//! HTTP/3 on the fast lane (RFC 9114).
//!
//! The state of one connection on top of the QUIC protocol core. It does no I/O: the
//! worker in `server::h3` feeds it and sends what it produced. Cached files are answered
//! where the request is read, from prebuilt header blocks and without a copy of the file.
//! Everything else runs on the full pipeline in its own task and streams its response
//! back, with back-pressure in both directions.

use super::fields::{Quick, Req};
use super::hpack::Fields;
use super::{Queue, files, qpack};
use crate::http::{BoxError, Resp};
use crate::proxy::fast::Form;
use crate::proxy::fast::relay::{Out, Relay};
use crate::server::{LocalRt, Server};
use bytes::{Buf, Bytes};
use http::{HeaderMap, StatusCode, header};
use http_body::Body;
use http_body_util::BodyExt;
use quinn_proto::{Connection, Dir, Event, ReadError, StreamEvent, StreamId, WriteError};
use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::AtomicUsize;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Request headers larger than this in total are refused.
const MAX_FIELDS: usize = 64 * 1024;
/// How long the QUIC and TLS handshake may take.
const HANDSHAKE: Duration = Duration::from_secs(10);
/// Bodies up to this size are copied behind their headers. That is cheaper than keeping
/// track of one more piece.
const COPY_BODY: usize = 4 * 1024;
/// How much of a request body may wait for its handler.
const BODY_BUFFER: usize = 64 * 1024;
/// What a piece of a body costs on top of its bytes.
const PIECE_COST: usize = 256;
/// A request body with a declared length up to this is received and checked in full
/// before the request runs, so a handler or upstream never sees one that is malformed.
const HOLD_BODY: u64 = 16 * 1024;
/// Frames and resets that cost the client nothing, allowed per second.
const CONTROL_BUDGET: u32 = 1000;

const DATA: u64 = 0;
const HEADERS: u64 = 1;
const SETTINGS: u64 = 4;
const GOAWAY: u64 = 7;
const MAX_PUSH_ID: u64 = 0xd;

const NO_ERROR: u32 = 0x100;
const INTERNAL_ERROR: u32 = 0x102;
const STREAM_CREATION_ERROR: u32 = 0x103;
const CLOSED_CRITICAL_STREAM: u32 = 0x104;
const FRAME_UNEXPECTED: u32 = 0x105;
const FRAME_ERROR: u32 = 0x106;
const EXCESSIVE_LOAD: u32 = 0x107;
const ID_ERROR: u32 = 0x108;
const SETTINGS_ERROR: u32 = 0x109;
const MISSING_SETTINGS: u32 = 0x10a;
const REQUEST_REJECTED: u32 = 0x10b;
const REQUEST_CANCELLED: u32 = 0x10c;
const REQUEST_INCOMPLETE: u32 = 0x10d;
const MESSAGE_ERROR: u32 = 0x10e;
const DECOMPRESSION_FAILED: u32 = 0x200;
const ENCODER_STREAM_ERROR: u32 = 0x201;
const DECODER_STREAM_ERROR: u32 = 0x202;

/// What is wrong, and how much of it has to end.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Fault {
    Stream(u32),
    Conn(u32),
}
use Fault::{Conn as Fatal, Stream as Bad};

/// A QUIC variable-length integer at the start of `b`, and its length.
fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let n = 1usize << (first >> 6);
    let b = b.get(..n)?;
    let v = b[1..]
        .iter()
        .fold(first as u64 & 0x3f, |v, b| v << 8 | *b as u64);
    Some((v, n))
}

fn put_varint(out: &mut Vec<u8>, v: u64) {
    match v {
        0..0x40 => out.push(v as u8),
        0x40..0x4000 => out.extend_from_slice(&(v as u16 | 0x4000).to_be_bytes()),
        0x4000..0x4000_0000 => out.extend_from_slice(&(v as u32 | 0x8000_0000).to_be_bytes()),
        _ => out.extend_from_slice(&(v | 0xc000_0000_0000_0000).to_be_bytes()),
    }
}

/// Where the reader of a stream is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum At {
    /// At a frame, or inside the type and length of one.
    Frame,
    /// Inside a frame that is needed whole, with this length.
    Whole(u64, usize),
    Data(u64),
    Skip(u64),
}

/// Splits a stream into frames, whatever pieces it arrives in.
#[derive(Debug)]
struct Frames {
    at: At,
    buf: Vec<u8>,
}

#[derive(Debug, PartialEq)]
enum Item {
    /// A frame that is not DATA, whole.
    Frame(u64, Bytes),
    /// The start of a DATA frame.
    Data,
    /// A piece of one.
    Piece(Bytes),
    /// An unknown frame, which is skipped.
    Unknown,
}

impl Frames {
    fn new() -> Frames {
        Frames {
            at: At::Frame,
            buf: Vec::new(),
        }
    }

    /// The next item in `data`. None if there is nothing whole in it, and then all of it
    /// was taken.
    fn next(&mut self, data: &mut Bytes) -> Result<Option<Item>, Fault> {
        loop {
            match self.at {
                At::Frame => {
                    if data.is_empty() {
                        return Ok(None);
                    }
                    let head = |b: &[u8]| {
                        let (ty, a) = varint(b)?;
                        let (len, b) = varint(&b[a..])?;
                        Some((ty, len, a + b))
                    };
                    let (ty, len) = if self.buf.is_empty() {
                        let Some((ty, len, n)) = head(data) else {
                            self.buf.extend_from_slice(data);
                            data.clear();
                            return Ok(None);
                        };
                        data.advance(n);
                        (ty, len)
                    } else {
                        self.buf.push(data.get_u8());
                        let Some((ty, len, _)) = head(&self.buf) else {
                            continue;
                        };
                        self.buf.clear();
                        (ty, len)
                    };
                    match ty {
                        DATA => {
                            if len > 0 {
                                self.at = At::Data(len);
                            }
                            return Ok(Some(Item::Data));
                        }
                        // those of HTTP/2 that have no meaning here
                        2 | 6 | 8 | 9 => return Err(Fatal(FRAME_UNEXPECTED)),
                        HEADERS | SETTINGS | GOAWAY | MAX_PUSH_ID | 3 | 5 => {
                            if len > MAX_FIELDS as u64 {
                                return Err(Fatal(EXCESSIVE_LOAD));
                            }
                            self.at = At::Whole(ty, len as usize);
                        }
                        _ => {
                            if len > 0 {
                                self.at = At::Skip(len);
                            }
                            return Ok(Some(Item::Unknown));
                        }
                    }
                }
                At::Whole(ty, len) => {
                    let missing = len - self.buf.len();
                    if data.len() < missing {
                        self.buf.extend_from_slice(data);
                        data.clear();
                        return Ok(None);
                    }
                    let rest = data.split_to(missing);
                    self.at = At::Frame;
                    let whole = if self.buf.is_empty() {
                        rest
                    } else {
                        self.buf.extend_from_slice(&rest);
                        std::mem::take(&mut self.buf).into()
                    };
                    return Ok(Some(Item::Frame(ty, whole)));
                }
                At::Data(left) | At::Skip(left) => {
                    if data.is_empty() {
                        return Ok(None);
                    }
                    let n = left.min(data.len() as u64);
                    let piece = data.split_to(n as usize);
                    let skip = matches!(self.at, At::Skip(_));
                    self.at = match (left - n, skip) {
                        (0, _) => At::Frame,
                        (l, true) => At::Skip(l),
                        (l, false) => At::Data(l),
                    };
                    if !skip {
                        return Ok(Some(Item::Piece(piece)));
                    }
                }
            }
        }
    }

    /// A stream may only end between two frames.
    fn at_end(&self) -> Result<(), Fault> {
        match self.at == At::Frame && self.buf.is_empty() {
            true => Ok(()),
            false => Err(Fatal(FRAME_ERROR)),
        }
    }
}

/// A piece of a request body on its way to the full pipeline.
enum Part {
    Data(Bytes),
    Trailers(HeaderMap),
    End,
}

struct Held {
    req: http::Request<ChanBody>,
    rt: LocalRt,
    head_only: bool,
}

struct Stream {
    frames: Frames,
    /// The request headers are complete.
    seen: bool,
    /// It had an unknown frame. Clients are told to send some (RFC 9114 section 7.2.8), so
    /// one with each request is not held against them.
    greased: bool,
    trailers: Option<HeaderMap>,
    /// The request is complete.
    fin: bool,
    left: Option<u64>,
    body_tx: Option<mpsc::UnboundedSender<Part>>,
    /// Cost of the pieces that the handler has not taken yet.
    waiting: usize,
    /// The client waits for a word before it sends the body, and has not had any.
    expects: bool,
    /// A request waiting for its body, or for what tells that it has none.
    held: Option<Box<Held>>,
    hold: Vec<u8>,
    /// When the request last moved.
    since: Instant,
    out: VecDeque<Bytes>,
    out_end: bool,
    shared: Option<Arc<Queue>>,
    task: Option<tokio::task::AbortHandle>,
}

impl Stream {
    fn new(now: Instant) -> Stream {
        Stream {
            frames: Frames::new(),
            seen: false,
            greased: false,
            trailers: None,
            fin: false,
            left: None,
            body_tx: None,
            waiting: 0,
            expects: false,
            held: None,
            hold: Vec::new(),
            since: now,
            out: VecDeque::new(),
            out_end: false,
            shared: None,
            task: None,
        }
    }
}

/// A stopped stream takes its handler with it, which may still wait for an upstream.
impl Drop for Stream {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
        if let Some(s) = &self.shared {
            s.close();
        }
    }
}

/// What a client sends in one direction.
enum Uni {
    /// The type is not complete yet.
    New(Vec<u8>),
    Control(Frames),
    Encoder,
    Decoder(Vec<u8>),
}

/// From the tasks of a connection to its worker.
pub struct Msg {
    pub conn: usize,
    pub serial: u64,
    id: StreamId,
    act: Act,
}

enum Act {
    /// A handler wants the body.
    Continue,
    Write(Bytes),
    /// The last piece, which is often the whole response.
    Last(Bytes),
    End,
    Reset,
    Consumed(usize),
}

#[derive(Clone)]
struct Wire {
    tx: mpsc::UnboundedSender<Msg>,
    conn: usize,
    serial: u64,
    id: StreamId,
}

impl Wire {
    fn send(&self, act: Act) -> bool {
        let (conn, serial, id) = (self.conn, self.serial, self.id);
        self.tx
            .send(Msg {
                conn,
                serial,
                id,
                act,
            })
            .is_ok()
    }
}

/// What a connection has to know about its surroundings.
pub struct Env {
    pub server: Arc<Server>,
    /// The listener.
    pub key: SocketAddr,
    pub remote: SocketAddr,
    /// How long this connection may be silent. A reload changes it for new ones only.
    pub idle: Duration,
    pub local: SocketAddr,
    pub tx: mpsc::UnboundedSender<Msg>,
    pub conn: usize,
    pub serial: u64,
}

pub struct Conn {
    env: Env,
    /// Response data of all streams that waits for the client.
    queued: Arc<AtomicUsize>,
    streams: HashMap<StreamId, Stream, ahash::RandomState>,
    uni: HashMap<StreamId, Uni, ahash::RandomState>,
    /// Which of the streams that exist once are there: control, encoder, decoder.
    single: [bool; 3],
    settings: bool,
    max_push: u64,
    /// The push that the last GOAWAY named, which may only go down.
    goaway: u64,
    control: Option<StreamId>,
    fields: Fields,
    block: Vec<u8>,
    inbox: Vec<Bytes>,
    /// Requests seen so far, which is what GOAWAY speaks of.
    next: u64,
    leaving: Option<Instant>,
    pub connected: bool,
    pub closed: bool,
    born: Instant,
    /// When a response last moved.
    moved: Instant,
    pinged: Instant,
    budget: (Instant, u32),
}

impl Conn {
    pub fn new(env: Env, now: Instant) -> Conn {
        Conn {
            env,
            queued: Arc::default(),
            streams: HashMap::default(),
            uni: HashMap::default(),
            single: [false; 3],
            settings: false,
            max_push: 0,
            goaway: u64::MAX,
            control: None,
            fields: Fields::default(),
            block: Vec::new(),
            inbox: Vec::new(),
            next: 0,
            leaving: None,
            connected: false,
            closed: false,
            born: now,
            moved: now,
            pinged: now,
            budget: (now, 0),
        }
    }

    pub fn serial(&self) -> u64 {
        self.env.serial
    }

    fn close(&mut self, q: &mut Connection, now: Instant, code: u32) {
        if !self.closed {
            q.close(now, code.into(), Bytes::new());
            self.gone();
        }
    }

    /// The connection is over: nothing that still works for it is of use.
    fn gone(&mut self) {
        self.closed = true;
        self.streams.clear();
    }

    /// Count something that costs the client nothing. Too much of it is abuse.
    fn control(&mut self, now: Instant) -> Result<(), Fault> {
        self.budget.1 += 1;
        if self.budget.1 > CONTROL_BUDGET {
            if now.duration_since(self.budget.0) < Duration::from_secs(1) {
                return Err(Fatal(EXCESSIVE_LOAD));
            }
            self.budget = (now, 0);
        }
        Ok(())
    }

    pub fn on_event(&mut self, q: &mut Connection, now: Instant, ev: Event) {
        if self.closed {
            return;
        }
        match ev {
            Event::Connected => {
                self.connected = true;
                self.moved = now;
                if let Some(id) = q.streams().open(Dir::Uni) {
                    self.control = Some(id);
                    let mut b = vec![0, SETTINGS as u8];
                    let mut set = vec![6]; // the largest field section that we take
                    put_varint(&mut set, MAX_FIELDS as u64);
                    put_varint(&mut b, set.len() as u64);
                    b.extend_from_slice(&set);
                    let _ = q.send_stream(id).write(&b);
                }
            }
            Event::ConnectionLost { reason } => {
                tracing::debug!(remote = %self.env.remote, "HTTP/3 connection ended: {reason}");
                self.gone();
            }
            Event::Stream(StreamEvent::Opened { dir }) => {
                while let Some(id) = q.streams().accept(dir) {
                    if dir == Dir::Uni {
                        self.uni.insert(id, Uni::New(Vec::new()));
                        self.on_uni(q, now, id);
                        continue;
                    }
                    self.next = self.next.max(id.index() + 1);
                    if self.leaving.is_some() {
                        // the client knows that it has to ask again elsewhere
                        let _ = q.recv_stream(id).stop(REQUEST_REJECTED.into());
                        let _ = q.send_stream(id).reset(REQUEST_REJECTED.into());
                        continue;
                    }
                    self.on_request(q, now, id, Stream::new(now));
                }
            }
            Event::Stream(StreamEvent::Readable { id }) => match id.dir() {
                Dir::Uni => self.on_uni(q, now, id),
                Dir::Bi => {
                    if let Some(s) = self.streams.remove(&id) {
                        self.on_request(q, now, id, s);
                    }
                }
            },
            Event::Stream(StreamEvent::Writable { id }) => self.pump(q, now, id),
            Event::Stream(StreamEvent::Stopped { id, .. }) => {
                if Some(id) == self.control {
                    return self.close(q, now, CLOSED_CRITICAL_STREAM);
                }
                let _ = q.send_stream(id).reset(REQUEST_CANCELLED.into());
                if self.streams.remove(&id).is_some() {
                    let _ = q.recv_stream(id).stop(REQUEST_CANCELLED.into());
                }
                if let Err(Fatal(c)) = self.control(now) {
                    self.close(q, now, c);
                }
            }
            _ => {}
        }
    }

    fn fault(&mut self, q: &mut Connection, now: Instant, id: StreamId, f: Fault) {
        match f {
            Fatal(code) => self.close(q, now, code),
            Bad(code) => {
                let _ = q.recv_stream(id).stop(code.into());
                let _ = q.send_stream(id).reset(code.into());
                if let Err(Fatal(c)) = self.control(now) {
                    self.close(q, now, c);
                }
            }
        }
    }

    /// Take what has arrived on `id`, up to `max` bytes, into the inbox.
    fn take(&mut self, q: &mut Connection, id: StreamId, max: usize) -> Taken {
        self.inbox.clear();
        let mut r = q.recv_stream(id);
        let Ok(mut chunks) = r.read(true) else {
            return Taken::Nothing;
        };
        let mut left = max;
        let end = loop {
            if left == 0 {
                break Taken::More;
            }
            match chunks.next(left) {
                Ok(Some(c)) => {
                    left -= c.bytes.len();
                    self.inbox.push(c.bytes);
                }
                Ok(None) => break Taken::End,
                Err(ReadError::Blocked) => break Taken::Nothing,
                Err(ReadError::Reset(_)) => break Taken::Reset,
            }
        };
        let _ = chunks.finalize();
        end
    }

    fn on_request(&mut self, q: &mut Connection, now: Instant, id: StreamId, mut s: Stream) {
        loop {
            if s.fin || s.waiting >= BODY_BUFFER {
                break;
            }
            let end = self.take(q, id, BODY_BUFFER - s.waiting);
            if end == Taken::Reset {
                // `s` goes, and its handler with it
                return self.fault(q, now, id, Bad(REQUEST_CANCELLED));
            }
            let mut inbox = std::mem::take(&mut self.inbox);
            let last = inbox.len().saturating_sub(1);
            let mut r = Ok(());
            for (i, data) in inbox.drain(..).enumerate() {
                let fin = end == Taken::End && i == last;
                r = r.and_then(|()| self.feed(q, now, id, &mut s, data, fin));
            }
            self.inbox = inbox;
            if r.is_ok() && end == Taken::End && !s.fin {
                r = self.request_end(now, id, &mut s);
            }
            if let Err(f) = r {
                return self.fault(q, now, id, f);
            }
            if end != Taken::More {
                break;
            }
        }
        // answered already, and nothing is left to send or to read
        if !(s.fin && s.out_end && s.out.is_empty()) {
            self.streams.insert(id, s);
        }
    }

    fn feed(
        &mut self,
        q: &mut Connection,
        now: Instant,
        id: StreamId,
        s: &mut Stream,
        mut data: Bytes,
        fin: bool,
    ) -> Result<(), Fault> {
        while let Some(item) = s.frames.next(&mut data)? {
            match item {
                Item::Frame(HEADERS, block) if s.trailers.is_none() => {
                    let mut fields = std::mem::take(&mut self.fields);
                    fields.clear();
                    let end = fin && data.is_empty();
                    let r = match qpack::decode(&block, &mut fields, MAX_FIELDS) {
                        Err(_) => Err(Fatal(DECOMPRESSION_FAILED)),
                        Ok(()) if s.seen => trailers(&fields).map(|t| s.trailers = Some(t)),
                        Ok(()) => self.request(q, now, id, s, &fields, end),
                    };
                    self.fields = fields;
                    s.seen = true;
                    r?;
                }
                Item::Data if s.seen && s.trailers.is_none() => {
                    if s.frames.at == At::Frame {
                        self.control(now)?;
                    }
                }
                Item::Piece(p) => self.body(now, id, s, p)?,
                Item::Unknown => {
                    if std::mem::replace(&mut s.greased, true) {
                        self.control(now)?;
                    }
                }
                Item::Frame(..) | Item::Data => return Err(Fatal(FRAME_UNEXPECTED)),
            }
        }
        Ok(())
    }

    fn body(
        &mut self,
        now: Instant,
        id: StreamId,
        s: &mut Stream,
        data: Bytes,
    ) -> Result<(), Fault> {
        s.since = now;
        if let Some(left) = &mut s.left {
            // a body that disagrees with its declared length must never reach an upstream
            *left = left
                .checked_sub(data.len() as u64)
                .ok_or(Bad(MESSAGE_ERROR))?;
        }
        if s.held.is_some() {
            if s.left.is_some() {
                s.hold.extend_from_slice(&data);
                return Ok(());
            }
            // there is a body after all, of a length that only its end will tell
            self.dispatch(id, s);
        }
        let Some(tx) = &s.body_tx else { return Ok(()) };
        s.waiting += data.len() + PIECE_COST;
        // a small piece would keep the whole packet that it came in
        let data = match data.len() {
            0..1024 => Bytes::copy_from_slice(&data),
            _ => data,
        };
        let _ = tx.send(Part::Data(data));
        Ok(())
    }

    fn request_end(&mut self, now: Instant, id: StreamId, s: &mut Stream) -> Result<(), Fault> {
        s.frames.at_end()?;
        if !s.seen {
            return Err(Bad(REQUEST_INCOMPLETE));
        }
        if s.left.is_some_and(|l| l > 0) {
            return Err(Bad(MESSAGE_ERROR));
        }
        s.fin = true;
        s.since = now;
        let tx = s.body_tx.take();
        if let Some(h) = &mut s.held {
            let b = h.req.body_mut();
            if s.hold.is_empty() && s.trailers.is_none() {
                b.rx = None;
                b.left = Some(0);
            }
        }
        if let Some(tx) = tx {
            if !s.hold.is_empty() {
                s.waiting += s.hold.len() + PIECE_COST;
                let _ = tx.send(Part::Data(std::mem::take(&mut s.hold).into()));
            }
            let _ = tx.send(s.trailers.take().map_or(Part::End, Part::Trailers));
        }
        if s.held.is_some() {
            self.dispatch(id, s);
        }
        Ok(())
    }

    fn request(
        &mut self,
        q: &mut Connection,
        now: Instant,
        id: StreamId,
        s: &mut Stream,
        fields: &Fields,
        end: bool,
    ) -> Result<(), Fault> {
        let r = Req::read(fields, end).ok_or(Bad(MESSAGE_ERROR))?;
        if r.authority.is_empty() {
            return Err(Bad(MESSAGE_ERROR));
        }
        // a client may have moved since the last request, and rules about addresses are for
        // the one it has now
        let peer = q.remote_address();
        self.env.remote = SocketAddr::new(peer.ip().to_canonical(), peer.port());
        let rt = self.env.server.local_runtime();
        let (key, remote) = (self.env.key, self.env.remote.ip());
        let block = &mut self.block;
        let mut body = None;
        let quick = r.quick(&rt, &key, remote, "HTTP/3.0", now, |hit, server| {
            body = file_response(block, hit, server, now);
        });
        if let Quick::Relay(r) = quick {
            s.fin = true;
            s.since = now;
            let shared = Queue::new(&self.queued);
            s.shared = Some(shared.clone());
            let wire = self.wire(id);
            s.task = Some(relay(r, Back { wire, shared }));
            return Ok(());
        }
        if let Quick::Done(_) = quick {
            s.fin = true;
            s.out_end = true;
            s.out.push_back(Bytes::copy_from_slice(&self.block));
            s.out.extend(body);
            self.moved = now;
            send(q, id, s, now, &mut self.moved);
            return Ok(());
        }
        let (tx, rx) = mpsc::unbounded_channel();
        let body = ChanBody {
            rx: (!end).then_some(rx),
            wire: self.wire(id),
            left: if end { Some(0) } else { r.length },
            expects: false,
        };
        let mut req = r
            .build(http::Version::HTTP_3, body)
            .ok_or(Bad(MESSAGE_ERROR))?;
        s.expects = !end && super::expects(req.headers());
        req.body_mut().expects = s.expects;
        s.body_tx = (!end).then_some(tx);
        s.fin = end;
        s.left = r.length;
        s.since = now;
        s.held = Some(Box::new(Held {
            req,
            rt,
            head_only: r.head_only(),
        }));
        // The end of the stream can come on its own, right after the headers. Until then a
        // GET without a length may still have a body. A POST without one may be a call that
        // goes both ways, where the client waits for us.
        let wait = !end
            && !s.expects
            && match r.length {
                Some(l) => l <= HOLD_BODY,
                None => matches!(r.method, b"GET" | b"HEAD"),
            };
        if !wait {
            self.dispatch(id, s);
        }
        Ok(())
    }

    fn wire(&self, id: StreamId) -> Wire {
        Wire {
            tx: self.env.tx.clone(),
            conn: self.env.conn,
            serial: self.env.serial,
            id,
        }
    }

    /// Start the handler of a request.
    fn dispatch(&mut self, id: StreamId, s: &mut Stream) {
        let Some(h) = s.held.take() else { return };
        let shared = Queue::new(&self.queued);
        s.shared = Some(shared.clone());
        let (key, remote, local) = (self.env.key, self.env.remote, self.env.local);
        let wire = self.wire(id);
        let task = tokio::spawn(async move {
            let resp = crate::server::handler::handle(h.req, h.rt, key, remote, local, true).await;
            match resp {
                Ok(r) => respond(r, wire, shared, h.head_only).await,
                Err(_) => {
                    wire.send(Act::Reset);
                }
            }
        });
        s.task = Some(task.abort_handle());
    }

    pub fn on_msg(&mut self, q: &mut Connection, now: Instant, m: Msg) {
        let id = m.id;
        let last = matches!(m.act, Act::Last(_));
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if matches!(m.act, Act::Continue) {
            if std::mem::take(&mut s.expects) {
                let mut b = Back::begin();
                qpack::put_status(&mut b, 100);
                let b: Bytes = framed(b).into();
                if let Some(sh) = &s.shared {
                    sh.add(b.len());
                }
                s.out.push_back(b);
                self.pump(q, now, id);
            }
            return;
        }
        if !matches!(m.act, Act::Consumed(_)) {
            s.expects = false;
        }
        match m.act {
            Act::Continue => {}
            Act::Write(b) | Act::Last(b) => {
                s.out_end = last;
                if s.out.is_empty() {
                    // it did not wait for the client until now
                    self.moved = self.moved.max(now);
                }
                s.out.push_back(b);
                self.pump(q, now, id);
            }
            Act::End => {
                s.out_end = true;
                self.pump(q, now, id);
            }
            Act::Reset => {
                self.streams.remove(&id);
                let _ = q.recv_stream(id).stop(INTERNAL_ERROR.into());
                let _ = q.send_stream(id).reset(INTERNAL_ERROR.into());
            }
            Act::Consumed(n) => {
                s.waiting = s.waiting.saturating_sub(n);
                if !s.fin
                    && s.waiting < BODY_BUFFER / 2
                    && let Some(s) = self.streams.remove(&id)
                {
                    self.on_request(q, now, id, s);
                }
            }
        }
    }

    /// Send what a stream has waiting.
    fn pump(&mut self, q: &mut Connection, now: Instant, id: StreamId) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        if send(q, id, s, now, &mut self.moved) {
            if !s.fin {
                // the answer did not need the rest of the request
                let _ = q.recv_stream(id).stop(NO_ERROR.into());
            }
            self.streams.remove(&id);
        }
    }

    fn on_uni(&mut self, q: &mut Connection, now: Instant, id: StreamId) {
        loop {
            let end = self.take(q, id, BODY_BUFFER);
            let mut inbox = std::mem::take(&mut self.inbox);
            let mut r = Ok(());
            for data in inbox.drain(..) {
                r = r.and_then(|()| self.feed_uni(q, now, id, data));
            }
            self.inbox = inbox;
            // that it ended counts for more than an instruction that is cut off
            let judge = matches!(r, Ok(()) | Err(Fatal(ENCODER_STREAM_ERROR)));
            if judge && matches!(end, Taken::End | Taken::Reset) {
                r = match self.uni.remove(&id) {
                    None | Some(Uni::New(_)) => Ok(()),
                    // the client can not do without these
                    Some(_) => Err(Fatal(CLOSED_CRITICAL_STREAM)),
                };
            }
            match r {
                Ok(()) => {}
                Err(Fatal(code)) => return self.close(q, now, code),
                Err(Bad(code)) => {
                    self.uni.remove(&id);
                    let _ = q.recv_stream(id).stop(code.into());
                    if let Err(Fatal(c)) = self.control(now) {
                        self.close(q, now, c);
                    }
                    return;
                }
            }
            if end != Taken::More {
                return;
            }
        }
    }

    fn feed_uni(
        &mut self,
        _q: &mut Connection,
        now: Instant,
        id: StreamId,
        mut data: Bytes,
    ) -> Result<(), Fault> {
        let Some(u) = self.uni.get_mut(&id) else {
            return Ok(());
        };
        if let Uni::New(b) = u {
            let ty = loop {
                if data.is_empty() {
                    return Ok(());
                }
                b.push(data.get_u8());
                if let Some((ty, _)) = varint(b) {
                    break ty;
                }
            };
            let (slot, new) = match ty {
                0 => (0, Uni::Control(Frames::new())),
                2 => (1, Uni::Encoder),
                3 => (2, Uni::Decoder(Vec::new())),
                // only a server pushes
                1 => return Err(Fatal(STREAM_CREATION_ERROR)),
                _ => return Err(Bad(STREAM_CREATION_ERROR)),
            };
            if std::mem::replace(&mut self.single[slot], true) {
                return Err(Fatal(STREAM_CREATION_ERROR));
            }
            *u = new;
        }
        match u {
            Uni::New(_) => Ok(()),
            // Without a table there is nothing to say on it, except that its size is 0.
            Uni::Encoder => match data.iter().all(|b| *b == 0x20) {
                true => Ok(()),
                false => Err(Fatal(ENCODER_STREAM_ERROR)),
            },
            Uni::Decoder(b) => {
                // stream cancellations are fine, but there is no insert to acknowledge
                for byte in data {
                    b.push(byte);
                    if b[0] & 0xc0 != 0x40 || b.len() > 10 {
                        return Err(Fatal(DECODER_STREAM_ERROR));
                    }
                    if (b.len() == 1 && byte & 0x3f != 0x3f) || (b.len() > 1 && byte < 0x80) {
                        b.clear();
                    }
                }
                Ok(())
            }
            Uni::Control(f) => {
                let mut free = 0;
                while let Some(item) = f.next(&mut data)? {
                    match item {
                        Item::Frame(SETTINGS, b) if !self.settings => {
                            self.settings = true;
                            settings(&b)?;
                        }
                        _ if !self.settings => return Err(Fatal(MISSING_SETTINGS)),
                        Item::Frame(MAX_PUSH_ID, b) => {
                            let n = one_varint(&b)?;
                            if n < self.max_push {
                                return Err(Fatal(ID_ERROR));
                            }
                            self.max_push = n;
                            free += 1;
                        }
                        // about pushes, and there are none
                        Item::Frame(GOAWAY, b) => {
                            let n = one_varint(&b)?;
                            if n > self.goaway {
                                return Err(Fatal(ID_ERROR));
                            }
                            self.goaway = n;
                            free += 1;
                        }
                        Item::Frame(3, b) => {
                            one_varint(&b)?;
                            return Err(Fatal(ID_ERROR));
                        }
                        Item::Unknown => free += 1,
                        _ => return Err(Fatal(FRAME_UNEXPECTED)),
                    }
                }
                for _ in 0..free {
                    self.control(now)?;
                }
                Ok(())
            }
        }
    }

    /// Take no more requests, and end once those that run are answered.
    pub fn leave(&mut self, q: &mut Connection, now: Instant) {
        if self.leaving.is_some() || self.closed {
            return;
        }
        self.leaving = Some(now);
        if let Some(id) = self.control {
            let mut n = Vec::new();
            put_varint(&mut n, self.next * 4);
            let mut b = vec![GOAWAY as u8, n.len() as u8];
            b.extend_from_slice(&n);
            let _ = q.send_stream(id).write(&b);
        }
    }

    /// After the connection had its turn: a leaving one is closed once the client has
    /// everything.
    pub fn settle(&mut self, q: &mut Connection, now: Instant) {
        if let Some(at) = self.leaving
            && !self.closed
        {
            let own = self.control.is_some() as usize;
            let done = self.streams.is_empty() && q.streams().send_streams() <= own;
            let grace = || self.env.server.grace();
            if done || !self.connected || now.duration_since(at) > grace() {
                self.close(q, now, NO_ERROR);
            }
        }
    }

    /// Once a second: end what takes too long.
    pub fn tick(&mut self, q: &mut Connection, now: Instant) {
        if self.closed {
            return;
        }
        if !self.connected {
            if now.duration_since(self.born) > HANDSHAKE {
                self.close(q, now, NO_ERROR);
            }
            return;
        }
        if self.streams.is_empty() {
            return;
        }
        let rt = self.env.server.local_runtime();
        let g = &rt.global;
        let mut late = Vec::new();
        let (mut stuck, mut works) = (false, false);
        for (id, s) in &self.streams {
            let age = now.duration_since(s.since);
            if (!s.seen && age > g.read_header_timeout)
                || (s.held.is_some() && age > g.read_body_timeout)
            {
                late.push(*id);
            }
            stuck |= !s.out.is_empty();
            works |= s.task.is_some();
        }
        for id in late {
            self.streams.remove(&id);
            self.fault(q, now, id, Bad(REQUEST_INCOMPLETE));
        }
        if stuck && now.duration_since(self.moved) > g.write_timeout {
            // a video that was paused, maybe. Other requests may be fine and go on.
            self.moved = now;
            let ids = self.streams.iter().filter(|(_, s)| !s.out.is_empty());
            for id in ids.map(|(id, _)| *id).collect::<Vec<_>>() {
                self.streams.remove(&id);
                let _ = q.recv_stream(id).stop(REQUEST_CANCELLED.into());
                let _ = q.send_stream(id).reset(REQUEST_CANCELLED.into());
            }
            if self.streams.is_empty() {
                return self.close(q, now, NO_ERROR);
            }
        }
        // a handler may take longer than the client is allowed to be silent
        if works && now.duration_since(self.pinged) > self.env.idle / 3 {
            self.pinged = now;
            q.ping();
        }
    }
}

#[derive(PartialEq, Clone, Copy)]
enum Taken {
    /// Nothing more for now.
    Nothing,
    /// There may be more, beyond what was asked for.
    More,
    End,
    Reset,
}

/// Hand what is waiting to QUIC. True once the response is complete.
fn send(
    q: &mut Connection,
    id: StreamId,
    s: &mut Stream,
    now: Instant,
    moved: &mut Instant,
) -> bool {
    let mut out = q.send_stream(id);
    while let Some(b) = s.out.front_mut() {
        if !b.is_empty() {
            match out.write_chunks(std::slice::from_mut(b)) {
                Ok(w) => {
                    *moved = now;
                    if let Some(sh) = &s.shared {
                        sh.sub(w.bytes);
                    }
                }
                Err(WriteError::Blocked) => return false,
                // stopped by the client: an event about it is on its way
                Err(_) => return false,
            }
        }
        if b.is_empty() {
            s.out.pop_front();
        }
    }
    if s.out_end {
        let _ = out.finish();
    }
    s.out_end
}

fn frame_head(out: &mut Vec<u8>, ty: u64, len: usize) {
    put_varint(out, ty);
    put_varint(out, len as u64);
}

/// Put a HEADERS frame around the field section that starts at 8.
fn seal(b: &mut [u8]) -> usize {
    let len = b.len() - 8;
    let mut head = Vec::with_capacity(8);
    frame_head(&mut head, HEADERS, len);
    let at = 8 - head.len();
    b[at..8].copy_from_slice(&head);
    at
}

/// Build the response for a cached file. Returns the body unless it was small enough to
/// go into `out`.
fn file_response(out: &mut Vec<u8>, hit: files::Hit, server: bool, now: Instant) -> Option<Bytes> {
    out.clear();
    let fields = hit.common_h3.len() + hit.head_h3.len() + hit.extra_h3.len();
    // type, a length of two bytes, and the fixed part, all of a known size
    out.extend_from_slice(&[HEADERS as u8, 0, 0, 0, 0]);
    qpack::put_status(out, hit.status);
    if server {
        qpack::put_named(out, qpack::SERVER, b"nginr");
    }
    qpack::put_named(out, qpack::DATE, &super::date_at(now));
    out.reserve(fields + COPY_BODY + 8);
    out.extend_from_slice(hit.common_h3);
    out.extend_from_slice(hit.head_h3);
    out.extend_from_slice(hit.extra_h3);
    let len = out.len() - 3;
    if len < 0x4000 {
        out[1..3].copy_from_slice(&(len as u16 | 0x4000).to_be_bytes());
    } else {
        // a very long configured header
        let mut head = Vec::new();
        frame_head(&mut head, HEADERS, len);
        out.splice(..3, head);
    }
    let body = hit.body?;
    frame_head(out, DATA, body.len());
    if body.len() <= COPY_BODY {
        out.extend_from_slice(body);
        return None;
    }
    Some(body.clone())
}

fn one_varint(b: &[u8]) -> Result<u64, Fault> {
    match varint(b) {
        Some((v, n)) if n == b.len() => Ok(v),
        _ => Err(Fatal(FRAME_ERROR)),
    }
}

fn settings(mut b: &[u8]) -> Result<(), Fault> {
    let mut seen = Vec::new();
    while !b.is_empty() {
        let (id, n) = varint(b).ok_or(Fatal(FRAME_ERROR))?;
        let (_, m) = varint(&b[n..]).ok_or(Fatal(FRAME_ERROR))?;
        b = &b[n + m..];
        // the settings of HTTP/2 that are gone, and anything said twice
        if matches!(id, 2..=5) || seen.contains(&id) || seen.len() > 64 {
            return Err(Fatal(SETTINGS_ERROR));
        }
        seen.push(id);
    }
    Ok(())
}

fn trailers(fields: &Fields) -> Result<HeaderMap, Fault> {
    let mut t = HeaderMap::new();
    for (n, v) in fields.iter() {
        // pseudo-header fields and upper case are not allowed here either
        let ok = !n.iter().any(|b| b.is_ascii_uppercase());
        match (
            http::HeaderName::from_bytes(n),
            http::HeaderValue::from_bytes(v),
        ) {
            (Ok(n), Ok(v)) if ok => t.append(n, v),
            _ => return Err(Bad(MESSAGE_ERROR)),
        };
    }
    Ok(t)
}

/// A request body on its way to a handler. What is taken makes room for more.
struct ChanBody {
    rx: Option<mpsc::UnboundedReceiver<Part>>,
    wire: Wire,
    left: Option<u64>,
    expects: bool,
}

impl Body for ChanBody {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        let Some(rx) = &mut self.rx else {
            return Poll::Ready(None);
        };
        let Poll::Ready(part) = rx.poll_recv(cx) else {
            if std::mem::take(&mut self.expects) {
                self.wire.send(Act::Continue);
            }
            return Poll::Pending;
        };
        if let Some(Part::Data(b)) = part {
            self.wire.send(Act::Consumed(b.len() + PIECE_COST));
            if let Some(l) = &mut self.left {
                *l = l.saturating_sub(b.len() as u64);
            }
            return Poll::Ready(Some(Ok(http_body::Frame::data(b))));
        }
        self.rx = None;
        Poll::Ready(match part {
            Some(Part::Trailers(t)) => Some(Ok(http_body::Frame::trailers(t))),
            Some(_) => None,
            None => Some(Err("the request was reset".into())),
        })
    }
    fn is_end_stream(&self) -> bool {
        self.rx.is_none()
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.left
            .map(http_body::SizeHint::with_exact)
            .unwrap_or_default()
    }
}

/// How a proxied response gets back to the client, see [`crate::proxy::fast::relay`].
struct Back {
    wire: Wire,
    shared: Arc<Queue>,
}

pub(crate) struct Coded;

impl Form for Coded {
    fn status(out: &mut Vec<u8>, status: u16, _: &str) {
        qpack::put_status(out, status);
    }
    fn field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
        super::fields::lower(name, |n| qpack::put_field(out, n, value));
    }
    fn length(out: &mut Vec<u8>, n: u64) {
        qpack::put_field(out, "content-length", n.to_string().as_bytes());
    }
    fn server(out: &mut Vec<u8>) {
        qpack::put_named(out, qpack::SERVER, b"nginr");
    }
    fn date(out: &mut Vec<u8>) {
        qpack::put_named(out, qpack::DATE, &super::date_bytes());
    }
    fn extra(out: &mut Vec<u8>, extra: &super::Extra) {
        out.extend_from_slice(&extra.h3);
    }
}

impl Back {
    fn send(&self, b: Vec<u8>, last: bool) {
        self.shared.add(b.len());
        self.wire.send(match last {
            true => Act::Last(b.into()),
            false => Act::Write(b.into()),
        });
    }
}

/// Wrap a field section that was written behind room for its frame.
fn framed(mut b: Vec<u8>) -> Vec<u8> {
    let at = seal(&mut b);
    b.drain(..at);
    b
}

/// On its own, so that the size of the task is not on the stack for every request.
#[inline(never)]
fn relay(r: Box<Relay>, back: Back) -> tokio::task::AbortHandle {
    tokio::spawn(r.run(back)).abort_handle()
}

impl Out for Back {
    type Form = Coded;
    fn begin() -> Vec<u8> {
        let mut b = Vec::with_capacity(512);
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&qpack::PREFIX);
        b
    }
    fn whole(&mut self, head: Vec<u8>, body: &[u8]) {
        let mut b = framed(head);
        if !body.is_empty() {
            b.reserve_exact(body.len() + 16);
            frame_head(&mut b, DATA, body.len());
            b.extend_from_slice(body);
        }
        self.send(b, true);
    }
    fn head(&mut self, head: Vec<u8>) {
        self.send(framed(head), false);
    }
    async fn data(&mut self, data: Bytes) -> bool {
        let mut b = Vec::with_capacity(16);
        frame_head(&mut b, DATA, data.len());
        self.send(b, false);
        self.shared.add(data.len());
        if !self.wire.send(Act::Write(data)) {
            return false;
        }
        self.shared.room().await;
        !self.shared.is_closed()
    }
    fn end(&mut self, trailers: &[httparse::Header<'_>]) {
        if !trailers.is_empty() {
            let mut b = Self::begin();
            for t in trailers {
                Coded::field(&mut b, t.name, t.value);
            }
            self.send(framed(b), false);
        }
        self.wire.send(Act::End);
    }
    fn reset(&mut self) {
        self.wire.send(Act::Reset);
    }
}

/// Send a response of the full pipeline back through the connection.
async fn respond(resp: Resp, wire: Wire, shared: Arc<Queue>, head_only: bool) {
    let write = |b: Vec<u8>| {
        shared.add(b.len());
        wire.send(Act::Write(b.into()))
    };
    let (parts, mut body) = resp.into_parts();
    let mut b = Vec::with_capacity(512);
    b.extend_from_slice(&[0; 8]);
    b.extend_from_slice(&qpack::PREFIX);
    qpack::put_status(&mut b, parts.status.as_u16());
    for (n, v) in &parts.headers {
        match n.as_str() {
            // connection-specific fields do not exist in HTTP/3
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
            | "te" => {}
            n => qpack::put_field(&mut b, n, v.as_bytes()),
        }
    }
    if !parts.headers.contains_key(header::DATE) {
        qpack::put_named(&mut b, qpack::DATE, &super::date_bytes());
    }
    let bodiless = matches!(
        parts.status,
        StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
    );
    if !head_only
        && !bodiless
        && !parts.headers.contains_key(header::CONTENT_LENGTH)
        && let Some(n) = body.size_hint().exact()
    {
        qpack::put_field(&mut b, "content-length", n.to_string().as_bytes());
    }
    let at = seal(&mut b);
    b.drain(..at);
    let last = |b: Vec<u8>| {
        shared.add(b.len());
        wire.send(Act::Last(b.into()));
    };
    if head_only || bodiless || body.is_end_stream() {
        return last(b);
    }
    // a small body goes along with the head, and mostly that is all there is
    let mut first = super::at_hand(&mut body).await;
    if let Some(Some(Ok(f))) = &first
        && let Some(d) = f.data_ref()
        && d.len() <= COPY_BODY
    {
        if !d.is_empty() {
            frame_head(&mut b, DATA, d.len());
            b.extend_from_slice(d);
        }
        first = None;
        if body.is_end_stream() {
            return last(b);
        }
    }
    if !write(b) {
        return;
    }
    loop {
        let next = match first.take() {
            Some(f) => f,
            None => body.frame().await,
        };
        let Some(frame) = next else { break };
        let Ok(frame) = frame else {
            wire.send(Act::Reset);
            return;
        };
        match frame.into_data() {
            Ok(data) if data.is_empty() => {}
            Ok(data) => {
                let mut b = Vec::with_capacity(16);
                frame_head(&mut b, DATA, data.len());
                shared.add(data.len());
                if !write(b) || !wire.send(Act::Write(data)) {
                    return;
                }
                // wait while the client is slower than the handler
                shared.room().await;
                if shared.is_closed() {
                    return;
                }
            }
            Err(frame) => {
                if let Ok(t) = frame.into_trailers() {
                    let mut b = vec![0; 8];
                    b.extend_from_slice(&qpack::PREFIX);
                    for (n, v) in &t {
                        qpack::put_field(&mut b, n.as_str(), v.as_bytes());
                    }
                    let at = seal(&mut b);
                    b.drain(..at);
                    write(b);
                    break;
                }
            }
        }
    }
    wire.send(Act::End);
}

/// The frame reader, with input cut at places that `data` chooses.
pub fn fuzz(data: &[u8]) {
    let Some((cut, rest)) = data.split_first() else {
        return;
    };
    let run = |step: usize| {
        let mut f = Frames::new();
        let mut seen: Vec<(u64, Vec<u8>)> = Vec::new();
        for c in rest.chunks(step.max(1)) {
            let mut c = Bytes::copy_from_slice(c);
            loop {
                match f.next(&mut c) {
                    Ok(None) => break,
                    Ok(Some(Item::Frame(t, b))) => seen.push((t, b.to_vec())),
                    Ok(Some(Item::Data)) => seen.push((DATA, Vec::new())),
                    Ok(Some(Item::Unknown)) => seen.push((u64::MAX, Vec::new())),
                    Ok(Some(Item::Piece(p))) => {
                        seen.last_mut().expect("inside a frame").1.extend(&p)
                    }
                    Err(e) => return (seen, Some(e), true),
                }
            }
            assert!(c.is_empty());
        }
        let end = f.at_end().is_ok();
        (seen, None, end)
    };
    assert_eq!(run(*cut as usize), run(usize::MAX));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_in_any_pieces() {
        for v in [0, 63, 64, 16383, 16384, 1 << 29, 1 << 30, (1 << 62) - 1] {
            let mut b = Vec::new();
            put_varint(&mut b, v);
            assert_eq!(varint(&b), Some((v, b.len())));
            assert_eq!(varint(&b[..b.len() - 1]), None);
        }
        let mut rng = fastrand::Rng::with_seed(9114);
        for _ in 0..50_000 {
            let mut b = vec![rng.u8(1..9)];
            for _ in 0..rng.usize(..4) {
                let n = rng.usize(..80);
                frame_head(&mut b, [0, 1, 4, 7, 0x21, 0x40][rng.usize(..6)], n);
                b.extend((0..n).map(|_| rng.u8(..)));
            }
            b.truncate(b.len() - rng.usize(..3).min(b.len() - 1));
            fuzz(&b);
        }
    }

    #[test]
    fn settings_frames() {
        assert_eq!(settings(&[]), Ok(()));
        assert_eq!(settings(&[6, 0x40, 0x64, 0x21, 0]), Ok(()));
        assert_eq!(settings(&[2, 0]), Err(Fatal(SETTINGS_ERROR)));
        assert_eq!(settings(&[6, 0, 6, 0]), Err(Fatal(SETTINGS_ERROR)));
        assert_eq!(settings(&[6]), Err(Fatal(FRAME_ERROR)));
    }
}
