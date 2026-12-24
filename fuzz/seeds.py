"""Write the starting inputs into corpus/: configs from the docs and small hand-made ones."""

import html
import pathlib
import re
import struct

here = pathlib.Path(__file__).parent
top = here.parent


def put(target, items):
    d = here / "corpus" / target
    d.mkdir(parents=True, exist_ok=True)
    for i, b in enumerate(items):
        (d / f"seed-{i:03}").write_bytes(b if isinstance(b, bytes) else b.encode())


blocks = []
for f in [top / "README.md", *(top / "docs").rglob("*.md")]:
    blocks += re.findall(r"```[a-z]*\n(.*?)```", f.read_text(), re.S)
page = (top / "site/docs/index.html").read_text()
for b in re.findall(r"<pre[^>]*>(.*?)</pre>", page, re.S):
    blocks.append(html.unescape(re.sub(r"<[^>]+>", "", b)))
# the strings in the tests hold most directives there are
strings = []
for f in [*(top / "tests").glob("*.rs"), *(top / "src").rglob("*.rs")]:
    for s in re.findall(r'"((?:[^"\\]|\\.)*\{\\n(?:[^"\\]|\\.)*)"', f.read_text(), re.S):
        s = re.sub(r"\\\n\s*", "", s)
        s = s.replace("\\n", "\n").replace("\\t", "\t").replace('\\"', '"')
        strings.append(s.replace("{{", "{").replace("}}", "}"))
put("config", blocks + strings)
put("nginx", [b for b in blocks + strings if ";" in b])

get = b"GET /%s HTTP/1.1\r\nHost: a.test\r\n%s\r\n"
reqs = [
    get % (b"", b""),
    get % (b"a.txt", b"Range: bytes=1-3\r\n"),
    get % (b"big.bin", b"Accept-Encoding: gzip, br;q=0\r\n"),
    get % (b"sub", b"Connection: close\r\n"),
    get % (b"a.txt", b"If-None-Match: \"x\"\r\nIf-Modified-Since: Thu, 01 Jan 2026 00:00:00 GMT\r\n"),
    b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello" + get % (b"a.txt", b""),
    b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
    b"HEAD /a%20b/../a.txt?x=1 HTTP/1.1\r\nHost: a.test:80\r\n\r\n",
]
put("request", reqs)
put("h1", [b"\x07" + a for a in reqs] + [b"\x01" + a + b for a in reqs for b in reqs[:3]])

head = b"HTTP/1.1 200 OK\r\n"
put(
    "response",
    [
        b"\0" + head + b"Content-Length: 5\r\n\r\nhello",
        b"\2" + head + b"Transfer-Encoding: chunked\r\nConnection: close, X-A\r\nX-A: 1\r\n\r\n",
        b"\4HTTP/1.1 100 Continue\r\n\r\n" + head + b"Keep-Alive: timeout=5\r\n\r\n",
        b"\1HTTP/1.0 304 Not Modified\r\nServer: x\r\nDate: y\r\n\r\n",
        b"5;a=b\r\nhello\r\n0\r\nX: y\r\n\r\n",
        b"0\r\n\r\n",
    ],
)


def lit(name, value):
    return b"\x40" + bytes([len(name)]) + name + bytes([len(value)]) + value


def block(path=b"/a.txt", extra=b""):
    return b"\x82\x87\x41\x06a.test\x04" + bytes([len(path)]) + path + extra


def frame(kind, flags, stream, body):
    return struct.pack(">I", len(body))[1:] + bytes([kind, flags]) + struct.pack(">I", stream) + body


put(
    "hpack",
    [
        block(),
        block(extra=lit(b"x-a", b"1")) + b"\xff" + block(extra=b"\xbe"),
        b"\x3f\x01" + block(extra=lit(b"cookie", b"a=1")),
        b"\x82\x86\x84\x41\x8c\xf1\xe3\xc2\xe5\xf2\x3a\x6b\xa0\xab\x90\xf4",
    ],
)
put(
    "h2",
    [
        frame(1, 5, 1, block()),
        frame(1, 5, 1, block(b"/big.bin")) + frame(8, 0, 0, b"\0\1\0\0") + frame(3, 0, 1, b"\0\0\0\x08"),
        frame(1, 1, 1, block()[:9]) + frame(9, 4, 1, block()[9:]),
        frame(1, 4, 1, block()) + frame(0, 0, 1, b"hello") + frame(0, 9, 1, b"\1a\0"),
        frame(4, 0, 0, b"\0\4\0\0\0\1") + frame(1, 5, 1, block()) + frame(8, 0, 1, b"\0\0\1\0"),
        frame(6, 0, 0, b"12345678") + frame(2, 0, 3, b"\0\0\0\1\x10") + frame(7, 0, 0, bytes(8)),
        frame(1, 0x2D, 1, b"\1\0\0\0\0\x10" + block() + b"\0"),
    ],
)


def rec(kind, body, pad=0):
    return bytes([1, kind, 0, 1]) + struct.pack(">HBB", len(body), pad, 0) + body + bytes(pad)


put(
    "fastcgi",
    [
        rec(6, b"Status: 404 Not Found\r\nContent-Type: text/plain\r\n\r\nno", 3) + rec(3, bytes(8)),
        rec(7, b"warning") + rec(6, b"Location: /x\n\n") + rec(6, b"") + rec(3, bytes(8)),
    ],
)
v2 = b"\r\n\r\n\0\r\nQUIT\n"
put(
    "proxy_protocol",
    [
        b"PROXY TCP4 1.2.3.4 5.6.7.8 1000 443\r\n",
        b"PROXY TCP6 2001:db8::1 ::1 1000 443\r\n",
        b"PROXY UNKNOWN\r\n",
        v2 + b"\x21\x11\0\x0c" + bytes(range(12)),
        v2 + b"\x21\x21\0\x24" + bytes(range(36)),
        v2 + b"\x20\0\0\0",
    ],
)
put(
    "paths",
    ["/a/%2e%2e/b//c/.", "/%61dmin/x?y", "bytes=0-9", "bytes=-5", "1h30m", "10MB", "1.5d",
     "10.0.0.0/8 ::1/128 192.168.0.0/16", "[::1]:80", "a.test:8080", "gzip;q=0.5, *;q=0", "1.1.1.1:80, 10.0.0.1"],
)
