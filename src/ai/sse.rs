//! Reading a stream of server-sent events, the form in which every provider streams.

use bytes::{Bytes, BytesMut};

/// An event larger than this is not one.
const MAX: usize = 16 << 20;

pub struct Event {
    /// As it came, with the empty line at the end.
    pub raw: Bytes,
    /// The `event:` field, often missing.
    pub name: String,
    /// The `data:` lines. Empty for a comment, which keeps a connection alive.
    pub data: String,
}

#[derive(Default)]
pub struct Reader {
    buf: BytesMut,
    /// Where the line that is not complete yet starts.
    line: usize,
    /// How far that line has been searched for its end.
    seen: usize,
}

impl Reader {
    /// Add what came in. False if an event does not end.
    pub fn push(&mut self, b: &[u8]) -> bool {
        self.buf.extend_from_slice(b);
        self.buf.len() <= MAX
    }

    pub fn next(&mut self) -> Option<Event> {
        loop {
            let Some(n) = self.buf[self.seen..].iter().position(|b| *b == b'\n') else {
                // a long event comes in many pieces: do not look at the first ones again
                self.seen = self.buf.len();
                return None;
            };
            let end = self.seen + n;
            let blank = matches!(&self.buf[self.line..end], b"" | b"\r");
            self.line = end + 1;
            self.seen = end + 1;
            if blank {
                return Some(self.cut(end + 1));
            }
        }
    }

    /// What is left when the stream ends without a last empty line.
    pub fn rest(&mut self) -> Option<Event> {
        let n = self.buf.len();
        let ev = (n > 0).then(|| self.cut(n))?;
        (!ev.data.is_empty()).then_some(ev)
    }

    fn cut(&mut self, n: usize) -> Event {
        let raw = self.buf.split_to(n).freeze();
        (self.line, self.seen) = (0, 0);
        let (mut name, mut data) = (String::new(), String::new());
        for l in String::from_utf8_lossy(&raw).lines() {
            let (k, v) = l.split_once(':').unwrap_or((l, ""));
            let v = v.strip_prefix(' ').unwrap_or(v);
            match k {
                "event" => name = v.into(),
                "data" => {
                    if !data.is_empty() {
                        data.push('\n');
                    }
                    data.push_str(v);
                }
                _ => {}
            }
        }
        Event { raw, name, data }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_in_any_pieces() {
        let text =
            "event: a\ndata: {\"x\":1}\n\n: ping\r\n\r\ndata: one\ndata: two\r\n\r\ndata: end";
        for size in 1..text.len() {
            let mut r = Reader::default();
            let mut got = Vec::new();
            for c in text.as_bytes().chunks(size) {
                assert!(r.push(c));
                while let Some(e) = r.next() {
                    got.push(e);
                }
            }
            got.extend(r.rest());
            let all: Vec<_> = got.iter().map(|e| (&*e.name, &*e.data)).collect();
            assert_eq!(
                all,
                [("a", "{\"x\":1}"), ("", ""), ("", "one\ntwo"), ("", "end")]
            );
            let raw: Vec<u8> = got.iter().flat_map(|e| e.raw.to_vec()).collect();
            assert_eq!(raw, text.as_bytes());
        }
    }
}
