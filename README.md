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
  <a href="#try-it">Try it</a> ·
  <a href="#why-nginr">Why nginr</a> ·
  <a href="#find-your-way">Guides</a> ·
  <a href="docs/benchmarks.md">Benchmarks</a>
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

## Try it

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

Put an app behind HTTPS with one command.

```sh
nginr reverse-proxy --from example.com --to localhost:3000
```

Or write an `Nginrfile` and start it with `nginr run`.

```nginr
example.com {
	encode
	root * /srv/www
	file_server
}

api.example.com {
	rate_limit 100r/s
	reverse_proxy app1:8080 app2:8080
}
```

Both sites get certificates from Let's Encrypt, renew them on time, redirect HTTP to HTTPS and speak HTTP/2.

Docker, systemd and other ways are in the [install guide](docs/install.md).

## Why nginr

You should not have to choose between fast, easy and secure.

### The same site, twice

An app with HTTPS, compression and WebSockets. In nginr that is all of it.

```nginr
app.example.com {
	encode
	reverse_proxy localhost:3000
}
```

<details>
<summary>In nginx it is this, and a tool like Certbot for the certificate</summary>

```nginx
map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}

server {
    listen 80;
    server_name app.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name app.example.com;

    ssl_certificate     /etc/letsencrypt/live/app.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/app.example.com/privkey.pem;

    gzip on;
    gzip_types text/css application/javascript application/json image/svg+xml;

    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Already have one of these? `nginr adapt` converts it.

</details>

### Side by side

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

### How fast

Requests per second on the same 4 vCPU server.

| Test | **nginr** | nginx | Caddy |
|---|---:|---:|---:|
| Static file | **732k** | 399k | 60k |
| HTTPS, HTTP/2 | **1.30M** | 461k | 30k |
| Reverse proxy | **309k** | 245k | 32k |
| Memory, 10k connections | **61 MB** | 141 MB | 513 MB |

All tests, how they were run and what to keep in mind are in the [benchmarks](docs/benchmarks.md).

## Find your way

| I want to | Go to |
|---|---|
| See everything it can do | [Features](docs/features.md) |
| Look up a directive | [Docs](https://svviitzerland.github.io/nginr/docs/) |
| Run it in Docker or as a service | [Install](docs/install.md) |
| Give each container its own site | [Containers](docs/containers.md) |
| Block attacks and bots | [Security](docs/security.md) |
| Add a login or a DNS provider | [Plugins](docs/plugins.md) |
| See all commands | [Commands](docs/commands.md) |

## Moving from another server

| From | Guide |
|---|---|
| nginx | `nginr adapt` converts your config. [Guide](docs/migrate/nginx.md) |
| Caddy | Your `Caddyfile` mostly runs as it is. [Guide](docs/migrate/caddy.md) |
| Traefik | Container labels, with fewer of them. [Guide](docs/migrate/traefik.md) |
| Nginx Proxy Manager | Three lines per proxy host. [Guide](docs/migrate/nginx-proxy-manager.md) |
| Apache | [Guide](docs/migrate/apache.md) |
| HAProxy | [Guide](docs/migrate/haproxy.md) |

[Start here](docs/migrate/README.md) for a switch without downtime. Every guide also says what nginr can not do yet.

## Credits

nginr stands on the shoulders of [nginx](https://nginx.org), [Caddy](https://caddyserver.com) and [Pingora](https://github.com/cloudflare/pingora). Their code and their users taught us what to build. Thank you.

## License

[Apache 2.0](LICENSE), the same license as Caddy and Pingora.
