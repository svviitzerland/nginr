<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="nginr" src="assets/banner-light.svg" width="560">
  </picture>
</p>

<h3 align="center">Fast as nginx. Easy as Caddy. Secure by default.</h3>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#docker">Docker</a> ·
  <a href="#moving-from-another-server">Moving to nginr</a> ·
  <a href="#features">Features</a> ·
  <a href="#security">Security</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="https://svviitzerland.github.io/nginr/docs/">Docs</a>
</p>

<p align="center">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-B7410E">
  <a href="https://github.com/svviitzerland/nginr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/svviitzerland/nginr?color=B7410E"></a>
  <a href="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024-B7410E?logo=rust">
  <img alt="Status" src="https://img.shields.io/badge/status-early-555">
  <a href="https://rustyard.store/apps/nginr/"><img alt="Listed on Rustyard" src="https://rustyard.store/badge.svg"></a>
</p>

nginr (say "engine rust") is a web server, reverse proxy and load balancer in one small binary.

```nginr
example.com {
	reverse_proxy localhost:3000
}
```

These three lines put your app on the internet with HTTPS, a certificate that renews itself, HTTP/2 and WebSocket.

## Install

Linux and macOS, x86_64 and ARM64:

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

Docker:

```sh
docker run -d --name nginr -p 80:80 -p 443:443 -v ./public:/srv:ro -v nginr:/data nginrhq/nginr
```

<details>
<summary>By hand, or from source</summary>

Download a file from [Releases](https://github.com/svviitzerland/nginr/releases) and put the binary on your `PATH`:

```sh
tar xzf nginr-v0.2.0-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 nginr-v0.2.0-x86_64-unknown-linux-gnu/nginr /usr/local/bin/
```

Or build it with `cargo build --release`.

The install script does the same. It checks the SHA-256 checksum first, and on Linux it lets nginr use ports 80 and 443 without root.

</details>

## Quick start

**1. Try it without a config.** This serves a folder on http://localhost:8080.

```sh
nginr file-server --root ./public --listen :8080
```

**2. Write a file named `Nginrfile`.** Point your domain at the machine first, so that nginr can get the certificate.

```nginr
example.com {
	root * /srv/www
	encode
	file_server
}

api.example.com {
	rate_limit 100r/s
	reverse_proxy app1:8080 app2:8080 {
		health_uri /health
	}
}
```

**3. Check it and run it.**

```sh
nginr validate
nginr run
```

After a change, `nginr reload` applies it without dropping a connection.

To start it with the machine, use the [systemd service](https://svviitzerland.github.io/nginr/docs/#service).

The [docs](https://svviitzerland.github.io/nginr/docs/) explain every directive with an example.

## Docker

The image is a download of less than 7 MB. It runs without root and on a read only disk. Certificates are kept in `/data`, so keep that volume.

To use your own config, put an `Nginrfile` in a folder and mount the folder:

```sh
docker run -d --name nginr -p 80:80 -p 443:443 -v ./config:/etc/nginr:ro -v nginr:/data nginrhq/nginr
docker exec nginr nginr reload   # after a change
```

There is a [compose file](docker/compose.yaml) to copy. The same image is on GitHub as `ghcr.io/svviitzerland/nginr`.

### Sites from container labels

Label a container and nginr serves it, with a certificate. When the container stops, the site goes with it.

```yaml
services:
  app:
    image: my/app
    labels:
      nginr: app.example.com
      nginr.port: 3000
```

Containers without the label stay private. Copy the [compose file for labels](docker/compose.labels.yaml) to start. The [Traefik guide](docs/migrate/traefik.md#labels) explains every label.

## Moving from another server

| From | How | |
|---|---|---|
| nginx | `nginr adapt` converts your config | [Guide](docs/migrate/nginx.md) |
| Caddy | Your `Caddyfile` mostly runs as it is | [Guide](docs/migrate/caddy.md) |
| Traefik | Container labels, with fewer of them | [Guide](docs/migrate/traefik.md) |
| Nginx Proxy Manager | Three lines per proxy host | [Guide](docs/migrate/nginx-proxy-manager.md) |
| Apache | One block per virtual host | [Guide](docs/migrate/apache.md) |
| HAProxy | One block per frontend | [Guide](docs/migrate/haproxy.md) |

Each guide shows the old and the new config side by side and says what nginr can not do. You can [switch without downtime](docs/migrate/README.md#switching-without-downtime).

## Why nginr

It takes one idea from each of three servers:

* **Fast like nginx.** One worker per CPU core, and nothing on the request path is shared between them.
* **Easy like Caddy.** HTTPS is automatic, the config is short, and an error names the file and line.
* **Safe like Pingora.** Written in Rust, so whole classes of memory bugs can not happen in its own code.

| | nginx | Caddy | Pingora | **nginr** |
|---|:---:|:---:|:---:|:---:|
| Thread per core, shared nothing | ✅ | | | ✅ |
| Automatic HTTPS | module | ✅ | | ✅ |
| Simple config file | | ✅ | | ✅ |
| Memory safe | | ✅ | ✅ | ✅ |
| No garbage collector pauses | ✅ | | ✅ | ✅ |
| Active health checks for free | paid | ✅ | ✅ | ✅ |
| Built in rate limiting | ✅ | plugin | ✅ | ✅ |
| Built in response cache | ✅ | plugin | ✅ | ✅ |
| Built in web application firewall | module | plugin | | ✅ |
| Built in bans for repeat offenders | | | | ✅ |
| TCP (L4) proxy | ✅ | plugin | ✅ | ✅ |
| Zero downtime binary upgrade | ✅ | | ✅ | ✅ |
| Reload without restarting workers | | ✅ | | ✅ |
| Converts your nginx.conf | | | | ✅ |

## Features

**Serving**
* Static files with ETag, ranges, precompressed files and directory listings
* zstd, Brotli and gzip compression
* `try_files` for single page apps
* PHP through PHP-FPM, for WordPress, Laravel and others

**Proxying**
* HTTP/1.1, HTTP/2, h2c, WebSocket and plain TCP
* Load balancing: round robin, weighted, least connections, sticky by IP, header or cookie, and more
* Active and passive health checks, retries and failover
* Response cache that asks your app once when many clients want the same page
* Sites from container labels
* PROXY protocol, in both directions

**HTTPS and access**
* Certificates from Let's Encrypt or your own CA, and a local CA for `localhost` and `*.test`
* Wildcard certificates through DNS, with Cloudflare or a service of your own
* Web application firewall, automatic bans, rate limits and CrowdSec block lists
* Login with a password, or through Authelia, Authentik or oauth2-proxy
* `challenge`, a small puzzle for browsers that keeps scrapers out

**Operations**
* Reload the config or upgrade the binary without dropping a connection
* Prometheus metrics, a status page and an admin API
* Access logs as JSON

## Security

On by default:

* **HTTPS everywhere**, with TLS 1.2 and 1.3 and post-quantum key exchange. HTTP redirects to it.
* **No way out of the site folder.** `..` and its encoded forms do not work. Symbolic links you put there are followed.
* **Hidden files stay hidden.** `.git` and `.env` answer 404.
* **One path, one rule.** `/%61dmin`, `//admin` and `/x/../admin` all count as `/admin`.
* **Real client addresses.** `X-Forwarded-For` counts only when a proxy you trust sends it.
* **Time limits** on headers, bodies, responses and handshakes, against clients that are slow on purpose.
* **A locked admin API**, on localhost only.

nginr uses a few lines of `unsafe` Rust for system calls. Some libraries below it are C, mainly AWS-LC for cryptography, zstd and the memory allocator.

Releases come with checksums and signed build provenance. Found a problem? See [SECURITY.md](SECURITY.md).

### The firewall

```nginr
example.com {
	waf
	ban 10 in 1m for 1h
	reverse_proxy localhost:3000
}
```

`waf` looks for SQL injection, XSS, command injection, path traversal and more. `ban` shuts out clients that keep failing. Start with `waf detect` to see what it would block.

| Test set | Result |
|---|---:|
| Attacks from [open-appsec](https://github.com/openappsec/waf-comparison-project), 73,924 requests | 95.9% blocked |
| Attacks from [GoTestWAF](https://github.com/wallarm/gotestwaf), OWASP set, 234 requests | 94.9% blocked |
| [OWASP CRS](https://github.com/coreruleset/coreruleset) regression tests, level 1, 2,085 requests | 27.6% blocked |
| Normal browsing from open-appsec, 104,113 requests | 0.34% blocked |

The rules were tuned with the first two sets, so expect less on attacks nobody has seen. The third row is low because nginr has a small set of precise rules and not the OWASP Core Rule Set.

It does not replace Cloudflare. No server can absorb a flood larger than its own network link. If you need that, put a CDN in front and keep `waf` on behind it. [More on what it can do and what it costs](https://svviitzerland.github.io/nginr/docs/#waf).

## Benchmarks

Requests per second on the same 4 vCPU AWS Graviton3 server, median of three runs. nginx and Caddy are tuned as their own docs suggest.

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

Two results need context. nginr compresses a file once and keeps the result, while nginx and Caddy compress it for every request. That is the whole gzip gap. In the HTTP/2 test nginr reached the network limit of the machine, so it could do more.

The next chart shows three identical 1 vCPU machines that get the same number of HTTPS requests at the same moment, step by step. Caddy stops keeping up at 16k per second and nginx at 82k. nginr still answers 138k.

![Requests answered, p99 latency, CPU and memory over HTTPS](assets/bench-tls.png)

The [docs](https://svviitzerland.github.io/nginr/docs/#benchmarks) have the full method, and [the same chart for plain HTTP](assets/bench-static.png) is here too.

## Commands

| Command | What it does |
|---|---|
| `nginr run` | Run the server |
| `nginr validate` | Check a config for errors |
| `nginr fmt` | Format a config |
| `nginr reload` | Load a new config with zero downtime |
| `nginr upgrade` | Swap the binary with zero downtime |
| `nginr stop` | Stop gracefully |
| `nginr health` | Check that a server is up, for containers |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr trust` | Trust the local CA |

## Credits

Thank you to [nginx](https://nginx.org), [Caddy](https://caddyserver.com) and [Pingora](https://github.com/cloudflare/pingora). Their code and their users taught us what to build.

## License

[Apache 2.0](LICENSE), the same license as Caddy and Pingora.
