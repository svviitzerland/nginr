# Features

What nginr has built in. How to configure each part is in the [docs](https://svviitzerland.github.io/nginr/docs/).

## Serving

* Static files with ETag, ranges, precompressed `.br` `.zst` `.gz` files and directory listings
* zstd, Brotli and gzip compression on the fly
* `try_files` for single page apps
* PHP through PHP-FPM with `php_fastcgi`, for WordPress, Laravel and others

## Proxying

* HTTP/1.1, HTTP/2, h2c and WebSocket, over TCP or a unix socket, and HTTP/3 towards clients
* [Load balancing](load-balancing.md) that picks the copy which will answer soonest, experimental
* Round robin, weighted, least connections, power of two choices, IP hash, URI hash, header hash, cookie hash and Ketama consistent hashing
* Active and passive health checks, retries and failover
* [Tunnel](tunnel.md) for apps behind a router, with HTTP, TCP and UDP, experimental
* Response cache with a cache lock, so a burst of misses hits your app once
* TCP proxy with `tcp/` site addresses, also by the name a TLS client asks for (`sni`)
* UDP proxy with `udp/` site addresses
* PROXY protocol, in both directions
* Sites from labels of your apps in [Docker](platforms/docker.md), [Swarm](platforms/swarm.md), [Nomad](platforms/nomad.md) and [Kubernetes](platforms/kubernetes.md), the last three experimental
* Names that lead to many copies, looked up again and again with `resolve`
* Copies of requests to a second app, shares between versions, and second tries by status
* [Egress proxy](egress.md) with a list of names and keys that programs never see, experimental

## AI

* [One address](ai.md) for Claude, GPT, Gemini, OpenRouter, Ollama, vLLM and others
* Apps made for OpenAI or Anthropic work with every model, also in streams, with tools and with pictures
* One name for several models, and the next one answers when the first is down
* A key for each app, with limits for tokens and requests
* The keys of your providers encrypted on disk and never sent to an app

## Security

* Automatic HTTPS with ACME, plus a local CA for `localhost` and `*.test`
* Client certificates (mTLS), for visitors and towards your apps
* Wildcard certificates through DNS, with Cloudflare, a service of your own or a [plugin](plugins.md) for Route 53, Hetzner, netcup and DuckDNS
* Web application firewall, automatic bans and block lists from CrowdSec
* `challenge`, a small puzzle for browsers that keeps scrapers out
* `forward_auth` for Authelia, Authentik, oauth2-proxy and others
* Experimental [plugins](plugins.md), such as login with Google or Keycloak and the addresses of Cloudflare
* Basic auth, allow and deny lists for addresses and countries, rate limiting and request size limits

## Operations

* Sites by command with `nginr site add`, live at once
* A [web interface](ui.md) for sites, AI and safety, only if you install it
* Hot reload with `nginr reload`, applied to open connections at once
* Binary upgrade with `nginr upgrade`, no dropped connections
* Admin API, Prometheus metrics, OpenTelemetry traces and a status page
* [Messages](notify.md) to Telegram, Discord, Slack, ntfy or a webhook when something is wrong, experimental
* JSON access logs written off the request path, with rotation
