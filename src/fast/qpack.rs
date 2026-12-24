//! QPACK (RFC 9204) for HTTP/3, without the dynamic table.
//!
//! The table is what lets one lost packet block every request behind it, so this server
//! offers none and uses none. That also makes a header block the same on every connection:
//! it is built once per cached file, as with HPACK.

use super::hpack::{Damaged, Fields, huffman_decode, int, put_int};

#[rustfmt::skip]
const STATIC: [(&str, &str); 99] = [
    (":authority", ""), (":path", "/"), ("age", "0"), ("content-disposition", ""),
    ("content-length", "0"), ("cookie", ""), ("date", ""), ("etag", ""),
    ("if-modified-since", ""), ("if-none-match", ""), ("last-modified", ""), ("link", ""),
    ("location", ""), ("referer", ""), ("set-cookie", ""), (":method", "CONNECT"),
    (":method", "DELETE"), (":method", "GET"), (":method", "HEAD"), (":method", "OPTIONS"),
    (":method", "POST"), (":method", "PUT"), (":scheme", "http"), (":scheme", "https"),
    (":status", "103"), (":status", "200"), (":status", "304"), (":status", "404"),
    (":status", "503"), ("accept", "*/*"), ("accept", "application/dns-message"),
    ("accept-encoding", "gzip, deflate, br"), ("accept-ranges", "bytes"),
    ("access-control-allow-headers", "cache-control"),
    ("access-control-allow-headers", "content-type"), ("access-control-allow-origin", "*"),
    ("cache-control", "max-age=0"), ("cache-control", "max-age=2592000"),
    ("cache-control", "max-age=604800"), ("cache-control", "no-cache"),
    ("cache-control", "no-store"), ("cache-control", "public, max-age=31536000"),
    ("content-encoding", "br"), ("content-encoding", "gzip"),
    ("content-type", "application/dns-message"), ("content-type", "application/javascript"),
    ("content-type", "application/json"),
    ("content-type", "application/x-www-form-urlencoded"), ("content-type", "image/gif"),
    ("content-type", "image/jpeg"), ("content-type", "image/png"),
    ("content-type", "text/css"), ("content-type", "text/html; charset=utf-8"),
    ("content-type", "text/plain"), ("content-type", "text/plain;charset=utf-8"),
    ("range", "bytes=0-"), ("strict-transport-security", "max-age=31536000"),
    ("strict-transport-security", "max-age=31536000; includesubdomains"),
    ("strict-transport-security", "max-age=31536000; includesubdomains; preload"),
    ("vary", "accept-encoding"), ("vary", "origin"), ("x-content-type-options", "nosniff"),
    ("x-xss-protection", "1; mode=block"), (":status", "100"), (":status", "204"),
    (":status", "206"), (":status", "302"), (":status", "400"), (":status", "403"),
    (":status", "421"), (":status", "425"), (":status", "500"), ("accept-language", ""),
    ("access-control-allow-credentials", "FALSE"),
    ("access-control-allow-credentials", "TRUE"), ("access-control-allow-headers", "*"),
    ("access-control-allow-methods", "get"),
    ("access-control-allow-methods", "get, post, options"),
    ("access-control-allow-methods", "options"),
    ("access-control-expose-headers", "content-length"),
    ("access-control-request-headers", "content-type"),
    ("access-control-request-method", "get"), ("access-control-request-method", "post"),
    ("alt-svc", "clear"), ("authorization", ""),
    ("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"),
    ("early-data", "1"), ("expect-ct", ""), ("forwarded", ""), ("if-range", ""),
    ("origin", ""), ("purpose", "prefetch"), ("server", ""), ("timing-allow-origin", "*"),
    ("upgrade-insecure-requests", "1"), ("user-agent", ""), ("x-forwarded-for", ""),
    ("x-frame-options", "deny"), ("x-frame-options", "sameorigin"),
];

pub const DATE: usize = 6;
pub const SERVER: usize = 92;
const STATUS: usize = 24;

fn string(src: &[u8], pos: &mut usize, prefix: u8, out: &mut Vec<u8>) -> Result<(), Damaged> {
    let huff = *src.get(*pos).ok_or(Damaged)? & (1 << prefix) != 0;
    let len = int(src, pos, prefix)?;
    let end = pos
        .checked_add(len)
        .filter(|e| *e <= src.len())
        .ok_or(Damaged)?;
    let raw = &src[*pos..end];
    *pos = end;
    if huff {
        huffman_decode(raw, out)
    } else {
        out.extend_from_slice(raw);
        Ok(())
    }
}

/// Decode one complete field section, appending to `out`. `max` bounds its size.
pub fn decode(src: &[u8], out: &mut Fields, max: usize) -> Result<(), Damaged> {
    let mut pos = 0;
    // Required Insert Count: anything but 0 needs the table that we do not have
    if int(src, &mut pos, 8)? != 0 {
        return Err(Damaged);
    }
    int(src, &mut pos, 7)?;
    while pos < src.len() {
        let b = src[pos];
        if b & 0xc0 == 0xc0 {
            // indexed, static
            let i = int(src, &mut pos, 6)?;
            let (n, v) = STATIC.get(i).ok_or(Damaged)?;
            out.push(n.as_bytes(), v.as_bytes());
        } else if b & 0xd0 == 0x50 {
            // literal, name from the static table
            let i = int(src, &mut pos, 4)?;
            let (n, _) = STATIC.get(i).ok_or(Damaged)?;
            out.add(
                |buf| {
                    buf.extend_from_slice(n.as_bytes());
                    Ok(())
                },
                |buf| string(src, &mut pos, 7, buf),
            )?;
        } else if b & 0xe0 == 0x20 {
            let at = std::cell::Cell::new(pos);
            let part = |prefix, buf: &mut Vec<u8>| {
                let mut p = at.get();
                let r = string(src, &mut p, prefix, buf);
                at.set(p);
                r
            };
            out.add(|buf| part(3, buf), |buf| part(7, buf))?;
            pos = at.get();
        } else {
            // everything else refers to the dynamic table
            return Err(Damaged);
        }
        if out.size() > max {
            return Err(Damaged);
        }
    }
    Ok(())
}

/// The start of a field section that does not use the dynamic table.
pub const PREFIX: [u8; 2] = [0, 0];

pub fn put_named(out: &mut Vec<u8>, name_index: usize, value: &[u8]) {
    put_int(out, 0x50, 4, name_index);
    put_int(out, 0, 7, value.len());
    out.extend_from_slice(value);
}

/// Any field. `name` must be lowercase.
pub fn put_field(out: &mut Vec<u8>, name: &str, value: &[u8]) {
    let mut named = None;
    for (i, (n, v)) in STATIC.iter().enumerate() {
        if *n == name {
            if v.as_bytes() == value {
                return put_int(out, 0xc0, 6, i);
            }
            named = named.or(Some(i));
        }
    }
    match named {
        Some(i) => put_named(out, i, value),
        None => {
            put_int(out, 0x20, 3, name.len());
            out.extend_from_slice(name.as_bytes());
            put_int(out, 0, 7, value.len());
            out.extend_from_slice(value);
        }
    }
}

pub fn put_status(out: &mut Vec<u8>, status: u16) {
    let i = match status {
        200 => 25,
        304 => 26,
        404 => 27,
        503 => 28,
        204 => 64,
        206 => 65,
        302 => 66,
        400 => 67,
        403 => 68,
        500 => 71,
        s => return put_named(out, STATUS, s.to_string().as_bytes()),
    };
    put_int(out, 0xc0, 6, i);
}

/// What is written reads back the same, and nothing breaks the reader.
pub fn fuzz(data: &[u8]) {
    let mut f = Fields::default();
    if decode(data, &mut f, 64 * 1024).is_err() {
        return;
    }
    let mut out = PREFIX.to_vec();
    for (n, v) in f.iter() {
        let Ok(n) = std::str::from_utf8(n) else {
            return;
        };
        put_field(&mut out, n, v);
    }
    let mut back = Fields::default();
    decode(&out, &mut back, 1 << 24).expect("our own block");
    assert!(f.iter().eq(back.iter()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks() {
        // RFC 9204, B.1
        let mut f = Fields::default();
        decode(b"\x00\x00\x51\x0b/index.html", &mut f, 1000).unwrap();
        assert_eq!(
            f.iter().next().unwrap(),
            (&b":path"[..], &b"/index.html"[..])
        );
        for s in [200, 201, 404, 599] {
            let mut b = PREFIX.to_vec();
            put_status(&mut b, s);
            let mut f = Fields::default();
            decode(&b, &mut f, 1000).unwrap();
            assert_eq!(f.iter().next().unwrap().1, s.to_string().as_bytes());
        }
        for bad in [
            &b""[..],
            b"\x00",
            b"\x01\x00",
            b"\x00\x00\x80",
            b"\x00\x00\xff\x40",
            b"\x00\x00\x51\x0b/ind",
            b"\x00\x00\x10",
            b"\x00\x00\x41\x00",
        ] {
            assert!(
                decode(bad, &mut Fields::default(), 1000).is_err(),
                "{bad:?}"
            );
        }
        assert!(decode(b"\x00\x00\x51\x0b/index.html", &mut Fields::default(), 40).is_err());
        let mut rng = fastrand::Rng::with_seed(9204);
        for _ in 0..100_000 {
            let mut b = vec![0, 0];
            b.extend((0..rng.usize(..24)).map(|_| rng.u8(..)));
            fuzz(&b);
        }
    }
}
