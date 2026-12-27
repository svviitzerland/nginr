# Security

What nginr protects from the start, and what you can add.

## Memory safety

nginr is written in Rust, so its own parsers and handlers can not overflow a buffer or use freed memory. The few lines of `unsafe` are direct system calls: handing sockets to a new process during upgrades, pinning workers to cores and steering connections to them. Some libraries below it are still C, mainly AWS-LC for cryptography, zstd and the memory allocator.

## On by default

- **HTTPS everywhere.** Certificates are issued and renewed for you. HTTP redirects to HTTPS
- **Modern TLS only.** TLS 1.2 and 1.3 through rustls and AWS-LC, with post-quantum key exchange (X25519MLKEM768) preferred
- **No path traversal.** `..` and its encoded forms can not leave the site root. Symbolic links you put there are followed
- **No leaked dotfiles.** `.git`, `.env` and other hidden files answer 404. `.well-known` still works
- **One path, one rule.** `/%61dmin`, `//admin` and `/x/../admin` are all `/admin` to your access rules
- **No spoofed client IPs.** `X-Forwarded-For` from clients is replaced unless they are a trusted proxy
- **Slowloris resistant.** Time limits on headers, bodies, responses and TLS handshakes
- **Locked admin API.** It listens on localhost only and blocks DNS rebinding, cross-site requests and anything that comes through a proxy
- **Safe passwords.** `nginr hash-password` makes bcrypt hashes. Older ones from `htpasswd` still work, so nobody has to choose a new password when you move. They are checked off the request path

## The firewall

`waf` inspects paths, queries, cookies, forms, JSON and uploads for SQL injection, XSS, command injection, path traversal and more. `ban` shuts out clients that keep failing, like fail2ban without the log parsing.

```nginr
example.com {
	waf
	ban 10 in 1m for 1h
	reverse_proxy localhost:3000
}
```

Start with `waf detect` to see what it would block.

### How much it catches

We measured it on public test sets. Read these numbers together, because a filter that blocks everything also detects everything.

| Test set | Result |
|---|---:|
| Attacks from [open-appsec](https://github.com/openappsec/waf-comparison-project), 73,924 requests | 95.9% blocked |
| Attacks from [GoTestWAF](https://github.com/wallarm/gotestwaf), OWASP set, 234 requests | 94.9% blocked |
| [OWASP CRS](https://github.com/coreruleset/coreruleset) regression tests, level 1, 2,085 requests | 27.6% blocked |
| Normal browsing from open-appsec, 104,113 requests | 0.34% blocked |

The rules were tuned with the first two sets, so expect less on attacks nobody has seen. The browsing sample was not used for tuning. The CRS row is low because CRS also reacts to single words such as a Java class name, and nginr does not.

### What it is not

This is a small set of precise rules. It is not the OWASP Core Rule Set and it does not replace Cloudflare. A server can not absorb a flood larger than its own network link, and without CrowdSec it does not know which addresses attacked someone else a minute ago. For floods, put a CDN in front and keep `waf` on behind it.

### What it costs

On a 4 vCPU Graviton3 server `waf` cost 6% of the throughput for static files, 3% for a plain proxy and 11% for proxied requests with the headers, cookies and query of a real browser. Memory grew by 11 MB. Without `waf` in the config nothing changes.

## Releases

Releases are built in GitHub Actions with signed build provenance and SHA-256 checksums. The installer verifies the checksum before it installs anything.

Found a problem? [Report it in private](../SECURITY.md).

[← All guides](README.md)
