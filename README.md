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
  <a href="#moving-from-another-server">Moving to nginr</a>
</p>

<p align="center">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-B7410E">
  <a href="https://github.com/svviitzerland/nginr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/svviitzerland/nginr?color=B7410E"></a>
  <a href="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024-B7410E?logo=rust">
  <img alt="Status" src="https://img.shields.io/badge/status-early-555">
  <a href="https://rustyard.store/apps/nginr/"><img alt="Listed on Rustyard" src="https://rustyard.store/badge.svg"></a>
</p>

nginr (say "engine rust") is a web server, reverse proxy and load balancer written in Rust.

It takes the best ideas in web serving and puts them in one small binary.

* **Fast, from nginx:** the worker model. One worker per CPU core, each with its own sockets, caches and upstream pool. Nothing on the request path is shared between cores.
* **Easy, from Caddy:** HTTPS is automatic. The config is a few readable lines. Errors tell you the file and line.
* **Secure, inspired by Pingora:** Cloudflare moved off nginx to a Rust proxy to get memory safety at the edge. nginr makes the same choice of language, with its own code and safe defaults on top.

## Install

Linux and macOS, x86_64 and ARM64.

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

The script picks the right binary, checks its SHA-256 checksum and installs it to `/usr/local/bin`. On Linux it also lets nginr bind ports 80 and 443 without running as root.

Prefer to do it by hand? Download a binary from [Releases](https://github.com/svviitzerland/nginr/releases), check it and put it on your `PATH`.

```sh
tar xzf nginr-v0.3.1-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 nginr-v0.3.1-x86_64-unknown-linux-gnu/nginr /usr/local/bin/
```

Building from source works too: `cargo build --release`.

### Docker

The image is a download of about 7 MB. It holds one static binary, runs without root and works on a read only disk.

```sh
docker run -d --name nginr -p 80:80 -p 443:443 \
  -v ./Nginrfile:/etc/nginr/Nginrfile:ro -v ./public:/srv:ro -v nginr:/data \
  nginrhq/nginr
```

Certificates are kept in `/data`. After you change the config run `docker exec nginr nginr reload`. There is a [compose file](docker/compose.yaml) to copy from. The same image is on GitHub as `ghcr.io/svviitzerland/nginr`.

### Sites from container labels

Add `docker` to the global options and label your containers. nginr adds the route and the certificate, and removes them when the container stops.

```yaml
services:
  app:
    image: my/app
    labels:
      nginr: app.example.com
      nginr.port: 3000
```

Containers without the label stay private. The [compose file for labels](docker/compose.labels.yaml) has the whole setup, with read only access to Docker. The [Traefik guide](docs/migrate/traefik.md) explains every label.

## Quick start

Serve a folder.

```sh
nginr file-server --root ./public --browse
```

Put an app behind HTTPS. nginr gets the certificate for you.

```sh
nginr reverse-proxy --from example.com --to localhost:3000
```

Or write an `Nginrfile`.

```nginr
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

To start it with the machine, use the [systemd service](https://svviitzerland.github.io/nginr/docs/#service).

That is a full production setup. Both sites get certificates from Let's Encrypt, renew them on time, redirect HTTP to HTTPS and speak HTTP/2.

## Moving from another server

| From | Guide |
|---|---|
| nginx | `nginr adapt` converts your config. [Guide](docs/migrate/nginx.md) |
| Caddy | Your `Caddyfile` mostly runs as it is. [Guide](docs/migrate/caddy.md) |
| Traefik | Container labels, with fewer of them. [Guide](docs/migrate/traefik.md) |
| Nginx Proxy Manager | Three lines per proxy host. [Guide](docs/migrate/nginx-proxy-manager.md) |
| Apache | [Guide](docs/migrate/apache.md) |
| HAProxy | [Guide](docs/migrate/haproxy.md) |

Every guide shows the old and the new way side by side and lists what nginr can not do yet. [Start here](docs/migrate/README.md) for a switch without downtime.

## Why nginr

You should not have to choose between fast, easy and secure.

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

## What you get

**Serving**
* Static files with ETag, ranges, precompressed `.br` `.zst` `.gz` files and directory listings
* zstd, Brotli and gzip compression on the fly
* `try_files` for single page apps
* PHP through PHP-FPM with `php_fastcgi`, for WordPress, Laravel and others

**Proxying**
* HTTP/1.1, HTTP/2, h2c and WebSocket, over TCP or a unix socket, and HTTP/3 towards clients
* Round robin, weighted, least connections, power of two choices, IP hash, URI hash, header hash, cookie hash and Ketama consistent hashing
* Active and passive health checks, retries and failover
* Response cache with a cache lock, so a burst of misses hits your app once
* TCP proxy with `tcp/` site addresses
* PROXY protocol, in both directions
* Sites from container labels

**Security**
* Automatic HTTPS with ACME, plus a local CA for `localhost` and `*.test`
* Wildcard certificates through DNS, with Cloudflare, a service of your own or a [plugin](docs/plugins.md) for Route 53, Hetzner, netcup and DuckDNS
* Web application firewall, automatic bans and block lists from CrowdSec
* `challenge`, a small puzzle for browsers that keeps scrapers out
* `forward_auth` for Authelia, Authentik, oauth2-proxy and others
* Experimental [plugins](docs/plugins.md), such as login with Google or Keycloak and the addresses of Cloudflare
* Basic auth, allow and deny lists for addresses and countries, rate limiting and request size limits

**Operations**
* Hot reload with `nginr reload`, applied to open connections at once
* Binary upgrade with `nginr upgrade`, no dropped connections
* Admin API, Prometheus metrics, OpenTelemetry traces and a status page
* JSON access logs written off the request path, with rotation

## Security

nginr is written in Rust, so its own parsers and handlers can not overflow a buffer or use freed memory. The few lines of `unsafe` are direct system calls: handing sockets to a new process during upgrades, pinning workers to cores and steering connections to them. Some libraries below it are still C, mainly AWS-LC for cryptography, zstd and the memory allocator.

On by default:

* **HTTPS everywhere.** Certificates are issued and renewed for you. HTTP redirects to HTTPS.
* **Modern TLS only.** TLS 1.2 and 1.3 through rustls and AWS-LC, with post-quantum key exchange (X25519MLKEM768) preferred.
* **No path traversal.** `..` and its encoded forms can not leave the site root. Symbolic links you put there are followed.
* **No leaked dotfiles.** `.git`, `.env` and other hidden files answer 404. `.well-known` still works.
* **One path, one rule.** `/%61dmin`, `//admin` and `/x/../admin` are all `/admin` to your access rules.
* **No spoofed client IPs.** `X-Forwarded-For` from clients is replaced unless they are a trusted proxy.
* **Slowloris resistant.** Time limits on headers, bodies, responses and TLS handshakes.
* **Locked admin API.** It listens on localhost only and blocks DNS rebinding and cross-site requests.
* **Safe passwords.** Basic auth only accepts bcrypt hashes, checked off the request path.

Releases are built in GitHub Actions with signed build provenance and SHA-256 checksums. The installer verifies the checksum before it installs anything. Found a problem? See [SECURITY.md](SECURITY.md).

### The firewall

`waf` inspects paths, queries, cookies, forms, JSON and uploads for SQL injection, XSS, command injection, path traversal and more. `ban` shuts out clients that keep failing, like fail2ban without the log parsing.

```nginr
example.com {
	waf
	ban 10 in 1m for 1h
	reverse_proxy localhost:3000
}
```

We measured it on public test sets. Read these numbers together, because a filter that blocks everything also detects everything.

| Test set | Result |
|---|---:|
| Attacks from [open-appsec](https://github.com/openappsec/waf-comparison-project), 73,924 requests | 95.9% blocked |
| Attacks from [GoTestWAF](https://github.com/wallarm/gotestwaf), OWASP set, 234 requests | 94.9% blocked |
| [OWASP CRS](https://github.com/coreruleset/coreruleset) regression tests, level 1, 2,085 requests | 27.6% blocked |
| Normal browsing from open-appsec, 104,113 requests | 0.34% blocked |

The rules were tuned with the first two sets, so expect less on attacks nobody has seen. The browsing sample was not used for tuning. The CRS row is low because CRS also reacts to single words such as a Java class name, and nginr does not.

This is a small set of precise rules. It is not the OWASP Core Rule Set and it does not replace Cloudflare. A server can not absorb a flood larger than its own network link, and without CrowdSec it does not know which addresses attacked someone else a minute ago. For floods, put a CDN in front and keep `waf` on behind it. Start with `waf detect` to see what it would block.

It is also cheap. On a 4 vCPU Graviton3 server `waf` cost 6% of the throughput for static files, 3% for a plain proxy and 11% for proxied requests with the headers, cookies and query of a real browser. Memory grew by 11 MB. Without `waf` in the config nothing changes.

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

## Commands

| Command | What it does |
|---|---|
| `nginr run` | Run the server |
| `nginr validate` | Check a config for errors |
| `nginr doctor` | Check upstreams, DNS, certificates and directories too |
| `nginr fmt` | Format a config |
| `nginr reload` | Load a new config with zero downtime |
| `nginr upgrade` | Swap the binary with zero downtime |
| `nginr stop` | Stop gracefully |
| `nginr health` | Check that a server is up, for containers |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr trust` | Trust the local CA |

## Credits

nginr stands on the shoulders of [nginx](https://nginx.org), [Caddy](https://caddyserver.com) and [Pingora](https://github.com/cloudflare/pingora). Their code and their users taught us what to build. Thank you.

## License

[Apache 2.0](LICENSE), the same license as Caddy and Pingora.
