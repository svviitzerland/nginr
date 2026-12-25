//! HPACK (RFC 7541) for the HTTP/2 fast lane.
//!
//! Decoding is complete: static and dynamic table, Huffman strings, table size updates.
//! Encoding is deliberately stateless (static table references and plain literals), so a
//! response header block can be built once per cached file and reused on every
//! connection.

use std::collections::VecDeque;
use std::sync::LazyLock;

/// Huffman code lengths per symbol (RFC 7541 Appendix B). The code is canonical, so the
/// lengths alone define it.
#[rustfmt::skip]
const LENS: [u8; 256] = [
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 30, 28,
    28, 28, 28, 28, 28, 28, 28, 28, 6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6,
    5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15, 6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7,
    7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8, 13, 19, 13, 14, 6,
    15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7,
    7, 7, 7, 15, 11, 14, 13, 28, 20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24, 22, 21, 20, 22, 22, 23, 23, 21,
    23, 22, 22, 24, 21, 22, 23, 23, 21, 21, 22, 21, 23, 22, 23, 23, 20, 22, 22, 22, 23, 22, 22, 23,
    26, 26, 20, 19, 22, 23, 22, 25, 26, 26, 26, 27, 27, 26, 24, 25, 19, 21, 26, 27, 27, 26, 27, 24,
    21, 21, 26, 26, 28, 27, 27, 27, 20, 24, 20, 21, 22, 21, 21, 23, 22, 22, 25, 25, 24, 24, 26, 23,
    26, 27, 26, 26, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
];
const EOS: u16 = 256;
const EOS_LEN: u8 = 30;

const EMIT: u8 = 1;
const FAIL: u8 = 2;
/// The decoder may stop here: what was consumed since the last symbol is valid padding.
const ACCEPT: u8 = 4;

#[derive(Clone, Copy, Default)]
struct Step {
    next: u16,
    byte: u8,
    flags: u8,
}

/// Huffman decoding four bits at a time: `[state * 16 + nibble]`. States are the inner
/// nodes of the code tree. Codes are at least five bits, so a nibble ends at most one.
static HUFF: LazyLock<Box<[Step]>> = LazyLock::new(build_huffman);

fn build_huffman() -> Box<[Step]> {
    const LEAF: u16 = 0x8000;
    // canonical code assignment: by length, then by symbol
    let len_of = |s: u16| if s == EOS { EOS_LEN } else { LENS[s as usize] };
    let mut syms: Vec<u16> = (0..=EOS).collect();
    syms.sort_by_key(|&s| (len_of(s), s));
    // tree as [zero child, one child] per inner node, node 0 is the root
    let mut tree: Vec<[u16; 2]> = vec![[0, 0]];
    let mut code: u32 = 0;
    let mut prev = len_of(syms[0]);
    for &s in &syms {
        let len = len_of(s);
        code <<= len - prev;
        prev = len;
        let mut node = 0usize;
        for i in (0..len).rev() {
            let bit = ((code >> i) & 1) as usize;
            if i == 0 {
                tree[node][bit] = LEAF | s;
            } else {
                if tree[node][bit] == 0 {
                    tree.push([0, 0]);
                    tree[node][bit] = (tree.len() - 1) as u16;
                }
                node = tree[node][bit] as usize;
            }
        }
        code += 1;
    }
    // padding is the start of EOS: at most seven one-bits
    let mut accept = vec![false; tree.len()];
    let mut node = 0usize;
    accept[0] = true;
    for _ in 0..7 {
        let next = tree[node][1];
        if next & LEAF != 0 {
            break;
        }
        node = next as usize;
        accept[node] = true;
    }
    let mut table = vec![Step::default(); tree.len() * 16];
    for state in 0..tree.len() {
        for nibble in 0..16usize {
            let mut node = state;
            let mut step = Step::default();
            for i in (0..4).rev() {
                let child = tree[node][(nibble >> i) & 1];
                if child & LEAF != 0 {
                    let sym = child & !LEAF;
                    if sym == EOS {
                        step.flags |= FAIL;
                        break;
                    }
                    step.flags |= EMIT;
                    step.byte = sym as u8;
                    node = 0;
                } else {
                    node = child as usize;
                }
            }
            step.next = node as u16;
            if accept[node] {
                step.flags |= ACCEPT;
            }
            table[state * 16 + nibble] = step;
        }
    }
    table.into_boxed_slice()
}

pub(super) fn huffman_decode(src: &[u8], out: &mut Vec<u8>) -> Result<(), Damaged> {
    let table = &**HUFF;
    let mut state = 0usize;
    let mut ok = true;
    for &b in src {
        for nibble in [b >> 4, b & 15] {
            let s = table[state * 16 + nibble as usize];
            if s.flags & FAIL != 0 {
                return Err(Damaged);
            }
            if s.flags & EMIT != 0 {
                out.push(s.byte);
            }
            state = s.next as usize;
            ok = s.flags & ACCEPT != 0;
        }
    }
    if ok { Ok(()) } else { Err(Damaged) }
}

#[rustfmt::skip]
const STATIC: [(&str, &str); 61] = [
    (":authority", ""), (":method", "GET"), (":method", "POST"), (":path", "/"),
    (":path", "/index.html"), (":scheme", "http"), (":scheme", "https"), (":status", "200"),
    (":status", "204"), (":status", "206"), (":status", "304"), (":status", "400"),
    (":status", "404"), (":status", "500"), ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"), ("accept-language", ""), ("accept-ranges", ""),
    ("accept", ""), ("access-control-allow-origin", ""), ("age", ""), ("allow", ""),
    ("authorization", ""), ("cache-control", ""), ("content-disposition", ""),
    ("content-encoding", ""), ("content-language", ""), ("content-length", ""),
    ("content-location", ""), ("content-range", ""), ("content-type", ""), ("cookie", ""),
    ("date", ""), ("etag", ""), ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
    ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""), ("if-range", ""),
    ("if-unmodified-since", ""), ("last-modified", ""), ("link", ""), ("location", ""),
    ("max-forwards", ""), ("proxy-authenticate", ""), ("proxy-authorization", ""),
    ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""), ("server", ""),
    ("set-cookie", ""), ("strict-transport-security", ""), ("transfer-encoding", ""),
    ("user-agent", ""), ("vary", ""), ("via", ""), ("www-authenticate", ""),
];

/// Static table index of a header name, for compact literals.
pub fn name_index(name: &str) -> Option<usize> {
    // names are unique from index 15 on, pseudo-headers are never looked up
    STATIC[14..]
        .iter()
        .position(|(n, _)| *n == name)
        .map(|i| i + 15)
}

/// A decoded header list. Names and values live in one buffer.
#[derive(Default)]
pub struct Fields {
    buf: Vec<u8>,
    idx: Vec<(u32, u32, u32)>,
}

impl Fields {
    pub fn clear(&mut self) {
        self.buf.clear();
        self.idx.clear();
    }
    pub(super) fn push(&mut self, name: &[u8], value: &[u8]) {
        let start = self.buf.len() as u32;
        self.buf.extend_from_slice(name);
        let mid = self.buf.len() as u32;
        self.buf.extend_from_slice(value);
        self.idx.push((start, mid, self.buf.len() as u32));
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&[u8], &[u8])> {
        self.idx.iter().map(|&(s, m, e)| {
            (
                &self.buf[s as usize..m as usize],
                &self.buf[m as usize..e as usize],
            )
        })
    }
    /// A field whose parts are written in place.
    pub(super) fn add(
        &mut self,
        name: impl FnOnce(&mut Vec<u8>) -> Result<(), Damaged>,
        value: impl FnOnce(&mut Vec<u8>) -> Result<(), Damaged>,
    ) -> Result<(), Damaged> {
        let start = self.buf.len() as u32;
        name(&mut self.buf)?;
        let mid = self.buf.len() as u32;
        value(&mut self.buf)?;
        self.idx.push((start, mid, self.buf.len() as u32));
        Ok(())
    }
    pub(super) fn size(&self) -> usize {
        self.buf.len() + self.idx.len() * 32
    }
}

/// The header block can not be decoded.
#[derive(Debug)]
pub struct Damaged;

/// Name and value.
type Field = (Box<[u8]>, Box<[u8]>);

pub struct Decoder {
    table: VecDeque<Field>,
    size: usize,
    max: usize,
    /// The limit we advertised in SETTINGS: the peer may not raise the table above it.
    cap: usize,
    max_list: usize,
    scratch: Vec<u8>,
}

pub(super) fn int(src: &[u8], pos: &mut usize, prefix: u8) -> Result<usize, Damaged> {
    let mask = (1u16 << prefix) as usize - 1;
    let mut v = *src.get(*pos).ok_or(Damaged)? as usize & mask;
    *pos += 1;
    if v < mask {
        return Ok(v);
    }
    let mut shift = 0;
    loop {
        let b = *src.get(*pos).ok_or(Damaged)?;
        *pos += 1;
        v += ((b & 0x7f) as usize) << shift;
        if b & 0x80 == 0 {
            return Ok(v);
        }
        shift += 7;
        if shift > 21 {
            return Err(Damaged);
        }
    }
}

impl Decoder {
    pub fn new(table_size: usize, max_list: usize) -> Decoder {
        Decoder {
            table: VecDeque::new(),
            size: 0,
            max: table_size,
            cap: table_size,
            max_list,
            scratch: Vec::new(),
        }
    }

    fn evict(&mut self) {
        while self.size > self.max {
            match self.table.pop_back() {
                Some((n, v)) => self.size -= n.len() + v.len() + 32,
                None => break,
            }
        }
    }

    fn insert(&mut self, name: &[u8], value: &[u8]) {
        let sz = name.len() + value.len() + 32;
        if sz > self.max {
            // larger than the whole table: it empties the table and is not stored
            self.table.clear();
            self.size = 0;
            return;
        }
        self.size += sz;
        self.table.push_front((name.into(), value.into()));
        self.evict();
    }

    /// Read a string into `scratch[from..]`, returning its end.
    fn string(&mut self, src: &[u8], pos: &mut usize) -> Result<(), Damaged> {
        let huff = *src.get(*pos).ok_or(Damaged)? & 0x80 != 0;
        let len = int(src, pos, 7)?;
        let end = pos
            .checked_add(len)
            .filter(|e| *e <= src.len())
            .ok_or(Damaged)?;
        let raw = &src[*pos..end];
        *pos = end;
        if self.scratch.len() + len * 2 > self.max_list * 2 {
            return Err(Damaged);
        }
        if huff {
            huffman_decode(raw, &mut self.scratch)
        } else {
            self.scratch.extend_from_slice(raw);
            Ok(())
        }
    }

    fn lookup(&self, i: usize, out: &mut Fields, name_only: bool) -> Result<(), Damaged> {
        if i == 0 {
            return Err(Damaged);
        }
        if i <= STATIC.len() {
            let (n, v) = STATIC[i - 1];
            out.push(n.as_bytes(), if name_only { b"" } else { v.as_bytes() });
            return Ok(());
        }
        let (n, v) = self.table.get(i - STATIC.len() - 1).ok_or(Damaged)?;
        out.push(n, if name_only { b"" } else { v });
        Ok(())
    }

    /// Decode one complete header block, appending to `out`. An error is fatal for the
    /// connection (the tables are out of sync).
    pub fn decode(&mut self, src: &[u8], out: &mut Fields) -> Result<(), Damaged> {
        let mut pos = 0;
        let mut fields_seen = false;
        while pos < src.len() {
            let b = src[pos];
            if b & 0x80 != 0 {
                // indexed field
                let i = int(src, &mut pos, 7)?;
                self.lookup(i, out, false)?;
            } else if b & 0xe0 == 0x20 {
                // dynamic table size update: only before the first field
                let n = int(src, &mut pos, 5)?;
                if fields_seen || n > self.cap {
                    return Err(Damaged);
                }
                self.max = n;
                self.evict();
                continue;
            } else {
                // literal: with incremental indexing (01), without (0000) or never (0001)
                let indexing = b & 0xc0 == 0x40;
                let i = int(src, &mut pos, if indexing { 6 } else { 4 })?;
                self.scratch.clear();
                let name_end = if i == 0 {
                    self.string(src, &mut pos)?;
                    self.scratch.len()
                } else {
                    0
                };
                self.string(src, &mut pos)?;
                if i == 0 {
                    let (n, v) = self.scratch.split_at(name_end);
                    out.push(n, v);
                } else {
                    self.lookup(i, out, true)?;
                    let last = out.idx.len() - 1;
                    out.buf.extend_from_slice(&self.scratch);
                    out.idx[last].2 = out.buf.len() as u32;
                }
                if indexing {
                    let &(s, m, e) = out.idx.last().ok_or(Damaged)?;
                    let (name, value) = (
                        out.buf[s as usize..m as usize].to_vec(),
                        out.buf[m as usize..e as usize].to_vec(),
                    );
                    self.insert(&name, &value);
                }
            }
            fields_seen = true;
            if out.size() > self.max_list {
                return Err(Damaged);
            }
        }
        Ok(())
    }
}

pub(super) fn put_int(out: &mut Vec<u8>, first: u8, prefix: u8, mut v: usize) {
    let mask = (1u16 << prefix) as usize - 1;
    if v < mask {
        out.push(first | v as u8);
        return;
    }
    out.push(first | mask as u8);
    v -= mask;
    while v >= 128 {
        out.push((v & 0x7f) as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// A field that is in the static table whole (`:status 200` is index 8).
pub fn put_indexed(out: &mut Vec<u8>, index: usize) {
    put_int(out, 0x80, 7, index);
}

/// Literal field without indexing, name from the static table.
pub fn put_named(out: &mut Vec<u8>, name_index: usize, value: &[u8]) {
    put_int(out, 0, 4, name_index);
    put_int(out, 0, 7, value.len());
    out.extend_from_slice(value);
}

/// Literal field without indexing. `name` must be lowercase.
pub fn put_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    match name_index(name) {
        Some(i) => put_named(out, i, value),
        None => {
            out.push(0);
            put_int(out, 0, 7, name.len());
            out.extend_from_slice(name.as_bytes());
            put_int(out, 0, 7, value.len());
            out.extend_from_slice(value);
        }
    }
}

pub fn put_status(out: &mut Vec<u8>, status: u16) {
    match status {
        200 => put_indexed(out, 8),
        204 => put_indexed(out, 9),
        206 => put_indexed(out, 10),
        304 => put_indexed(out, 11),
        400 => put_indexed(out, 12),
        404 => put_indexed(out, 13),
        500 => put_indexed(out, 14),
        s => {
            let d = [
                b'0' + (s / 100 % 10) as u8,
                b'0' + (s / 10 % 10) as u8,
                b'0' + (s % 10) as u8,
            ];
            put_named(out, 8, &d);
        }
    }
}

pub const DATE: usize = 33;
pub const SERVER: usize = 54;

/// Decode header blocks one after the other on one connection, then check that what this
/// server writes reads back the same.
#[cfg(fuzzing)]
pub fn fuzz(data: &[u8]) {
    const LIST: usize = 16 * 1024;
    let mut d = Decoder::new(4096, LIST);
    for block in data.split(|b| *b == 0xff) {
        let mut f = Fields::default();
        if d.decode(block, &mut f).is_err() {
            return;
        }
        assert!(f.size() <= LIST);
        let held: usize = d.table.iter().map(|(n, v)| n.len() + v.len() + 32).sum();
        assert_eq!(held, d.size);
        assert!(held <= 4096);
        let mut out = Vec::new();
        let mut want = Vec::new();
        for (n, v) in f.iter() {
            if let Ok(n) = std::str::from_utf8(n) {
                put_field(&mut out, n, v);
                want.push((n.as_bytes().to_vec(), v.to_vec()));
            }
        }
        let mut back = Fields::default();
        assert!(Decoder::new(4096, LIST).decode(&out, &mut back).is_ok());
        let got: Vec<_> = back.iter().map(|(n, v)| (n.to_vec(), v.to_vec())).collect();
        assert_eq!(got, want);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn list(f: &Fields) -> Vec<(String, String)> {
        f.iter()
            .map(|(n, v)| {
                (
                    String::from_utf8_lossy(n).into(),
                    String::from_utf8_lossy(v).into(),
                )
            })
            .collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect()
    }

    /// RFC 7541 Appendix C.4: three requests on one connection, Huffman coded.
    #[test]
    fn rfc_requests_with_huffman() {
        let mut d = Decoder::new(4096, 16 * 1024);
        let mut f = Fields::default();
        d.decode(&hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"), &mut f)
            .unwrap();
        assert_eq!(
            list(&f),
            pairs(&[
                (":method", "GET"),
                (":scheme", "http"),
                (":path", "/"),
                (":authority", "www.example.com")
            ])
        );
        f.clear();
        d.decode(&hex("8286 84be 5886 a8eb 1064 9cbf"), &mut f)
            .unwrap();
        assert_eq!(list(&f)[3], (":authority".into(), "www.example.com".into()));
        assert_eq!(list(&f)[4], ("cache-control".into(), "no-cache".into()));
        f.clear();
        d.decode(
            &hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"),
            &mut f,
        )
        .unwrap();
        assert_eq!(
            list(&f),
            pairs(&[
                (":method", "GET"),
                (":scheme", "https"),
                (":path", "/index.html"),
                (":authority", "www.example.com"),
                ("custom-key", "custom-value")
            ])
        );
        assert_eq!(d.size, 164);
    }

    /// RFC 7541 Appendix C.3.1, without Huffman.
    #[test]
    fn rfc_request_plain() {
        let mut d = Decoder::new(4096, 16 * 1024);
        let mut f = Fields::default();
        d.decode(
            &hex("8286 8441 0f77 7777 2e65 7861 6d70 6c65 2e63 6f6d"),
            &mut f,
        )
        .unwrap();
        assert_eq!(list(&f)[3].1, "www.example.com");
        assert_eq!(d.size, 57);
    }

    #[test]
    fn rejects_bad_input() {
        let mut f = Fields::default();
        // index 0, index past both tables, truncated string, EOS inside a string
        for bad in ["80", "ff00", "4005 6162", "0085 ffff ffff ff"] {
            let mut d = Decoder::new(4096, 16 * 1024);
            assert!(d.decode(&hex(bad), &mut f).is_err(), "{bad}");
        }
        // padding longer than seven bits
        assert!(huffman_decode(&hex("ffff"), &mut Vec::new()).is_err());
        // table size update above our limit, and after a field
        let mut d = Decoder::new(4096, 16 * 1024);
        assert!(d.decode(&hex("3fe1 3f"), &mut f).is_err());
        let mut d = Decoder::new(4096, 16 * 1024);
        assert!(d.decode(&hex("82 20"), &mut f).is_err());
        // header list limit
        let mut d = Decoder::new(4096, 64);
        let mut f = Fields::default();
        assert!(d.decode(&hex("8282 8282 8282 8282"), &mut f).is_err());
    }

    #[test]
    fn eviction() {
        let mut d = Decoder::new(64, 16 * 1024);
        let mut f = Fields::default();
        // two literals with indexing, each 32 + 2 bytes: the second evicts the first
        d.decode(&hex("4001 6101 62 4001 6301 64"), &mut f).unwrap();
        assert_eq!(d.table.len(), 1);
        assert_eq!(&*d.table[0].0, b"c");
        f.clear();
        d.decode(&hex("be"), &mut f).unwrap();
        assert_eq!(list(&f), pairs(&[("c", "d")]));
    }

    #[test]
    fn encoder_round_trip() {
        let mut out = Vec::new();
        put_status(&mut out, 200);
        put_status(&mut out, 503);
        put_field(&mut out, "content-type", b"text/plain");
        put_field(&mut out, "x-custom", &[b'v'; 300]);
        put_named(&mut out, SERVER, b"nginr");
        let mut d = Decoder::new(4096, 16 * 1024);
        let mut f = Fields::default();
        d.decode(&out, &mut f).unwrap();
        let l = list(&f);
        assert_eq!(l[0], (":status".into(), "200".into()));
        assert_eq!(l[1], (":status".into(), "503".into()));
        assert_eq!(l[2], ("content-type".into(), "text/plain".into()));
        assert_eq!(l[3].1.len(), 300);
        assert_eq!(l[4], ("server".into(), "nginr".into()));
        assert!(d.table.is_empty());
    }

    /// Random and damaged header blocks never panic the decoder or make it exceed its
    /// limits, and fields written by the encoder helpers read back unchanged.
    #[test]
    fn fuzz_decoder() {
        let mut rng = fastrand::Rng::with_seed(0x687061636b);
        let seeds = [
            hex("8286 8441 8cf1 e3c2 e5f2 3a6b a0ab 90f4 ff"),
            hex("8287 85bf 4088 25a8 49e9 5ba9 7d7f 8925 a849 e95b b8e8 b4bf"),
            hex("4803 3330 3258 0770 7269 7661 7465 6e1d 4d6f 6e2c 2032 3120 4f63 7420 3230 3133"),
            hex("3fe1 1f82 8684 4088 25a8 49e9 5ba9 7d7f"),
        ];
        for round in 0..40_000 {
            let mut d = Decoder::new(4096, 8 * 1024);
            let mut f = Fields::default();
            // several blocks on one connection: the dynamic table carries over
            for _ in 0..rng.usize(1..4) {
                let mut block = if round % 8 == 0 {
                    (0..rng.usize(..120))
                        .map(|_| rng.u8(..))
                        .collect::<Vec<u8>>()
                } else {
                    seeds[rng.usize(..seeds.len())].clone()
                };
                for _ in 0..rng.usize(..4) {
                    if block.is_empty() {
                        break;
                    }
                    let at = rng.usize(..block.len());
                    match rng.u8(..4) {
                        0 => block[at] = rng.u8(..),
                        1 => block.truncate(at),
                        2 => block.insert(at, rng.u8(..)),
                        _ => block[at] ^= 1 << rng.u8(..8),
                    }
                }
                f.clear();
                if d.decode(&block, &mut f).is_err() {
                    break;
                }
                assert!(f.size() <= 8 * 1024 + 4096, "list limit: {}", f.size());
                assert!(d.size <= 4096, "table limit: {}", d.size);
            }
        }
        for _ in 0..5_000 {
            let mut block = Vec::new();
            let mut want = Vec::new();
            for _ in 0..rng.usize(1..8) {
                let name: String = (0..rng.usize(1..20))
                    .map(|_| {
                        rng.choice(b"abcdefghijklmnopqrstuvwxyz-".iter())
                            .map(|b| *b as char)
                            .unwrap()
                    })
                    .collect();
                let name = *rng
                    .choice(&["content-type", "etag", "x-frame-options", name.as_str()])
                    .unwrap();
                let value: Vec<u8> = (0..rng.usize(..60)).map(|_| rng.u8(0x20..0x7f)).collect();
                put_field(&mut block, name, &value);
                want.push((name.to_string(), String::from_utf8(value).unwrap()));
            }
            let mut d = Decoder::new(4096, 16 * 1024);
            let mut f = Fields::default();
            d.decode(&block, &mut f).unwrap();
            assert_eq!(list(&f), want);
        }
    }
}
