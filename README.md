<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="nginr" src="assets/banner-light.svg" width="560">
  </picture>
</p>

<h3 align="center">Fast as nginx. Easy as Caddy. Secure by default.</h3>

<p align="center">
  <a href="https://svviitzerland.github.io/nginr/">Website</a> ·
  <a href="https://svviitzerland.github.io/nginr/docs/">Docs</a> ·
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#security">Security</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#coming-from-nginx">Coming from nginx</a>
</p>

<p align="center">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-B7410E">
  <a href="https://github.com/svviitzerland/nginr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/svviitzerland/nginr?color=B7410E"></a>
  <a href="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024-B7410E?logo=rust">
  <img alt="Status" src="https://img.shields.io/badge/status-early-555">
</p>

nginr (say "engine rust") is a web server, reverse proxy and load balancer written in Rust.

It takes the best ideas in web serving and puts them in one small binary.

* **Fast, from nginx:** the worker model. One worker per CPU core, each with its own sockets, caches and upstream pool. Nothing on the request path is shared between cores.
* **Easy, from Caddy:** HTTPS is automatic. The config is a few readable lines. Errors tell you the file and line.
* **Secure, from Pingora:** Cloudflare moved off nginx to a Rust proxy to get memory safety at the edge. nginr brings that same Rust foundation to everyone, with safe defaults on top.

## Why nginr

You should not have to choose between fast, easy and secure.

| | nginx | Caddy | Pingora | **nginr** |
|---|:---:|:---:|:---:|:---:|
| Thread per core, shared nothing | ✅ | | | ✅ |
| Automatic HTTPS | | ✅ | | ✅ |
| Simple config file | | ✅ | | ✅ |
| Memory safe | | ✅ | ✅ | ✅ |
| No garbage collector pauses | ✅ | | ✅ | ✅ |
| Active health checks for free | paid | ✅ | ✅ | ✅ |
| Built in rate limiting | ✅ | plugin | ✅ | ✅ |
| Built in response cache | ✅ | plugin | ✅ | ✅ |
| TCP (L4) proxy | ✅ | plugin | ✅ | ✅ |
| Zero downtime binary upgrade | ✅ | | ✅ | ✅ |
| Reload without restarting workers | | ✅ | | ✅ |
| Converts your nginx.conf | | | | ✅ |

## Security

Most web server CVEs are memory bugs in C code. nginr is written in safe Rust, so that whole class of bugs is gone. The few lines of `unsafe` are direct system calls: handing sockets to a new process during upgrades, pinning workers to cores and steering connections to them.

Safe defaults, with nothing to turn on:

* **HTTPS everywhere.** Certificates are issued and renewed for you. HTTP redirects to HTTPS.
* **Modern TLS only.** TLS 1.2 and 1.3 through rustls and AWS-LC, with post-quantum key exchange (X25519MLKEM768) preferred.
* **No path traversal.** File paths are resolved inside the site root and can not escape it.
* **No spoofed client IPs.** `X-Forwarded-For` from clients is replaced unless they are a trusted proxy.
* **Slowloris resistant.** Header read timeouts, TLS handshake timeouts, size limits and connection load shedding.
* **Locked admin API.** It listens on localhost only and blocks DNS rebinding and cross-site requests.
* **Safe passwords.** Basic auth only accepts bcrypt hashes, checked off the request path.
* **Built in protection.** Rate limiting, IP allow and deny lists and request body limits, with no plugins.

Releases are built in GitHub Actions with signed build provenance and SHA-256 checksums. The installer verifies the checksum before it installs anything. Found a problem? See [SECURITY.md](SECURITY.md).

## Benchmarks

Same 4 vCPU AWS Graviton3 server, same files, same backend. nginx and Caddy tuned as their own docs suggest. Requests per second unless noted, median of three runs.

| Test | **nginr** | nginx 1.31 | Caddy 2 | vs nginx |
|---|---:|---:|---:|---:|
| Static file, 1 KB | **732k** | 399k | 60k | 1.8x |
| Static file with access log | **610k** | 380k | 42k | 1.6x |
| Static file, 10k connections | **536k** | 321k | 51k | 1.7x |
| HTTPS, HTTP/1.1 | **529k** | 294k | 63k | 1.8x |
| HTTPS, HTTP/2 | **1.30M** | 461k | 30k | 2.8x |
| New TLS connections | **18.4k** | 9.4k | 7.5k | 2.0x |
| Reverse proxy | **309k** | 245k | 32k | 1.3x |
| gzip JSON | **702k** | 48k | 30k | 15x |
| Memory, idle | **27 MB** | 134 MB | 48 MB | 5x less |
| Memory, HTTPS load | **43 MB** | 153 MB | 100 MB | 3.6x less |
| Memory, 10k connections | **61 MB** | 141 MB | 513 MB | 2.3x less |

nginr is ahead of nginx in every test and far ahead of Caddy. Two results need context. nginr compresses a file once and reuses the result, while nginx and Caddy compress on every request, and that is the whole gzip gap. In the HTTP/2 test nginr reached the network limit of the machine with a little over half its CPU in use, so its real ceiling is higher. Full method in the [docs](https://svviitzerland.github.io/nginr/docs/#benchmarks).

### At the same request rate

Three identical 1 vCPU machines, one server on each. All three are sent the same number of requests per second at the same moment, and that number is raised step by step. No request failed on any of them.

Plain HTTP, 1 KB file. At 100k requests per second nginr uses 51% of the CPU and nginx 90%. Caddy stops keeping up at 17k and nginx at 116k. nginr still answers 199k.

![Requests answered, p99 latency, CPU and memory over HTTP](assets/bench-static.png)

HTTPS, same file. At 70k requests per second nginr uses 52% of the CPU and nginx 88%. Caddy stops keeping up at 16k and nginx at 82k. nginr still answers 138k with a p99 of 6 ms.

![Requests answered, p99 latency, CPU and memory over HTTPS](assets/bench-tls.png)

Once a server gets more requests than it can answer they queue up, which is why its latency climbs into seconds.

## Install

Linux and macOS, x86_64 and ARM64.

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

The script picks the right binary, checks its SHA-256 checksum and installs it to `/usr/local/bin`. On Linux it also lets nginr bind ports 80 and 443 without running as root.

Prefer to do it by hand? Download a binary from [Releases](https://github.com/svviitzerland/nginr/releases), check it and put it on your `PATH`.

```sh
tar xzf nginr-v0.1.1-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 nginr-v0.1.1-x86_64-unknown-linux-gnu/nginr /usr/local/bin/
```

Building from source works too: `cargo build --release`.

## Quick start

Serve a folder.

```sh
nginr file-server --root ./public --browse
```

Put an app behind HTTPS. nginr gets the certificate for you.

```sh
nginr reverse-proxy --from example.com --to localhost:3000
```

Or write a `Nginrfile`.

```
example.com {
	encode zstd gzip
	root * /srv/www
	file_server
}

api.example.com {
	rate_limit 100r/s
	reverse_proxy app1:8080 app2:8080 {
		lb_policy least_conn
		health_uri /health
	}
}
```

Then run it.

```sh
nginr run
```

That is a full production setup. Both sites get certificates from Let's Encrypt, renew them on time, redirect HTTP to HTTPS and speak HTTP/2.

## What you get

**Serving**
* Static files with ETag, ranges, precompressed `.br` `.zst` `.gz` files and directory listings
* zstd, Brotli and gzip compression on the fly
* `try_files` for single page apps

**Proxying**
* HTTP/1.1, HTTP/2, h2c and WebSocket
* Round robin, weighted, least connections, power of two choices, IP hash, URI hash, header hash, cookie hash and Ketama consistent hashing
* Active and passive health checks, retries and failover
* Response cache with a cache lock, so a burst of misses hits your app once
* TCP proxy with `tcp/` site addresses

**Security**
* Automatic HTTPS with ACME, plus a local CA for `localhost` and `*.test`
* TLS 1.3 with post-quantum key exchange (X25519MLKEM768)
* Basic auth, IP allow and deny lists, rate limiting and request size limits

**Operations**
* Hot reload with `nginr reload`, applied to open connections at once
* Binary upgrade with `nginr upgrade`, no dropped connections
* Admin API, Prometheus metrics and a status page
* JSON access logs written off the request path

## Coming from nginx

```sh
nginr adapt --nginx /etc/nginx/nginx.conf --out Nginrfile
```

nginr reads your `server`, `location`, `upstream`, `proxy_pass`, `try_files`, `return`, `rewrite`, `gzip` and more. Anything it can not convert is kept as a `TODO` comment so nothing is lost silently.

Location matching follows the nginx rules exactly. `=` first, then the longest prefix, then `^~`, then regex in order.

## Coming from Caddy

Your `Caddyfile` mostly works as it is. nginr looks for a `Nginrfile` first and then a `Caddyfile`. Directives, matchers, snippets, `import` and placeholders work the way you know them.

## Commands

| Command | What it does |
|---|---|
| `nginr run` | Run the server |
| `nginr validate` | Check a config for errors |
| `nginr fmt` | Format a config |
| `nginr reload` | Load a new config with zero downtime |
| `nginr upgrade` | Swap the binary with zero downtime |
| `nginr stop` | Stop gracefully |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr trust` | Trust the local CA |

## Credits

nginr stands on the shoulders of [nginx](https://nginx.org), [Caddy](https://caddyserver.com) and [Pingora](https://github.com/cloudflare/pingora). Their code and their users taught us what to build. Thank you.

## License

[Apache 2.0](LICENSE), the same license as Caddy and Pingora.
