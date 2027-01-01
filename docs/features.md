# Features

Everything that is built in. How to configure each part is in the [reference](https://svviitzerland.github.io/nginr/docs/).

## Web server

- Static files with ETag, ranges, precompressed `.br` `.zst` `.gz` files and directory listings
- zstd, Brotli and gzip compression on the fly
- `try_files` for single page apps
- PHP through PHP-FPM with `php_fastcgi`, for WordPress, Laravel and others
- Apps that speak uWSGI or SCGI <sup>experimental</sup>
- Files that only your app gives out, with `X-Accel-Redirect` <sup>experimental</sup>

## Reverse proxy and load balancer

- HTTP/1.1, HTTP/2, h2c and WebSocket, over TCP or a unix socket, and HTTP/3 towards clients
- [Load balancing](load-balancing.md) <sup>experimental</sup> that picks the copy which will answer soonest
- Round robin, weighted, least connections, power of two choices, IP hash, URI hash, header hash, cookie hash and Ketama consistent hashing
- Active and passive health checks, retries and failover
- [Tunnel](tunnel.md) <sup>experimental</sup> for apps behind a router, with HTTP, TCP and UDP
- Response cache with a cache lock, so a burst of misses hits your app once
- TCP proxy with `tcp/` site addresses, also by the name a TLS client asks for (`sni`)
- UDP proxy with `udp/` site addresses
- [Mail proxy](mail.md) <sup>experimental</sup> for IMAP, POP3 and SMTP, with one address in front of several mail servers
- PROXY protocol, in both directions
- `map` for values that depend on others, and `replace` for other text in pages <sup>experimental</sup>
- `circuit_breaker`, a rest for an app that fails <sup>experimental</sup>
- Names that lead to many copies, looked up again and again with `resolve`
- Copies of requests to a second app, shares between versions, and second tries by status

## AI gateway

- [One address](ai.md) for Claude, GPT, Gemini, OpenRouter, Ollama, vLLM and others
- Apps made for OpenAI or Anthropic work with every model, also in streams, with tools and with pictures
- One name for several models, and the next one answers when the first is down
- A key for each app, with limits for tokens and requests
- The keys of your providers encrypted on disk and never sent to an app
- [Egress proxy](egress.md) <sup>experimental</sup> with a list of names an agent may reach, and keys it never sees

## Security

- Automatic HTTPS with ACME, plus a local CA for `localhost` and `*.test`
- Certificates for the domains of your customers, ordered when somebody comes <sup>experimental</sup>
- Client certificates (mTLS), for visitors and towards your apps
- Wildcard certificates through DNS, with Cloudflare, a service of your own or a [plugin](plugins.md) for Route 53, Hetzner, netcup and DuckDNS
- Web application firewall, automatic bans and block lists from CrowdSec
- `challenge`, a small puzzle for browsers that keeps scrapers out
- `secure_link` for links that stop working after a while <sup>experimental</sup>
- `forward_auth` for Authelia, Authentik, oauth2-proxy and others
- [Plugins](plugins.md) <sup>experimental</sup> such as login with Google or Keycloak and the addresses of Cloudflare
- Basic auth, allow and deny lists for addresses and countries, rate limiting and request size limits

## Platforms

- One label puts an app online in [Docker](platforms/docker.md)
- The same in [Kubernetes](platforms/kubernetes.md), [Swarm](platforms/swarm.md) and [Nomad](platforms/nomad.md) <sup>experimental</sup>
- [Functions](functions.md) <sup>experimental</sup> in virtual machines that sleep without visitors, with fire
- Kubernetes with Ingress, the Gateway API and the annotations of ingress-nginx

## Operations

- Sites by command with `nginr site add`, live at once
- A [web interface](ui.md) for sites, AI and safety, only if you install it
- Hot reload with `nginr reload`, applied to open connections at once
- Binary upgrade with `nginr upgrade`, no dropped connections
- Admin API, Prometheus metrics, OpenTelemetry traces and a status page
- [Notifications](notify.md) <sup>experimental</sup> on Telegram, Discord, Slack, ntfy or a webhook when something is wrong
- JSON access logs written off the request path, with rotation

[← All guides](README.md)
