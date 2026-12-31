<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="nginr" src="assets/banner-light.svg" width="480">
  </picture>
</p>

<h3 align="center">Web server, reverse proxy, load balancer and AI gateway. All in one.</h3>

<p align="center">Extremely fast, with automatic HTTPS and a built-in firewall. Written in Rust.</p>

<p align="center">
  <a href="https://github.com/svviitzerland/nginr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/svviitzerland/nginr?color=B7410E"></a>
  <a href="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-B7410E"></a>
  <a href="https://deepwiki.com/svviitzerland/nginr"><img alt="Ask DeepWiki" src="https://img.shields.io/badge/Ask-DeepWiki-555"></a>
</p>

<p align="center">
  <a href="https://svviitzerland.github.io/nginr/">Website</a> ·
  <a href="docs/README.md">Docs</a> ·
  <a href="#install">Install</a> ·
  <a href="docs/benchmarks.md">Benchmarks</a> ·
  <a href="docs/comparison.md">Comparison</a>
</p>

<p align="center">
  <a href="https://svviitzerland.github.io/nginr/"><img alt="Visitors and apps that use AI pass through nginr, to three apps in orange and three AI models in blue" src="assets/machine.gif" width="830"></a>
</p>

nginr (say "engine rust") puts your websites, apps and AI models online.

<p align="center">
  <a href="docs/benchmarks.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/bench-dark.svg">
      <source media="(prefers-color-scheme: light)" srcset="assets/bench-light.svg">
      <img alt="Requests per second on one CPU. nginr 193,000, nginx 117,000, Caddy 17,000." src="assets/bench-light.svg" width="660">
    </picture>
  </a>
</p>

<p align="center"><i>A 1 KB file over HTTP, on three identical machines. <a href="docs/benchmarks.md">All results</a></i></p>

## Highlights

- **Web server** for static files, single page apps and PHP
- **Reverse proxy** with HTTP/3, WebSocket, TCP, UDP and a response cache
- **[Load balancer](docs/load-balancing.md)** with health checks, retries and sticky sessions
- **[AI gateway](docs/ai.md)** with one address for Claude, GPT, Gemini, Ollama and others
- **Automatic HTTPS**, certificates are issued and renewed for you
- **[Firewall](docs/security.md)**, rate limits and automatic bans, all built in
- **[Docker and Kubernetes](docs/platforms/README.md)**, one label puts an app online
- **[Web interface](docs/ui.md)** if you would rather click than type
- **No downtime** when you change the config or update nginr

## Install

On Linux and macOS:

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

With Docker:

```sh
docker run -d --name nginr -p 80:80 -p 443:443 -v nginr:/data nginrhq/nginr
```

Kubernetes, systemd and other ways are in the [install guide](docs/install.md).

## Quick start

Show the folder you are in on port 8080:

```sh
nginr file-server --root . --browse
```

For real sites, write a file called `Nginrfile`:

```nginr
example.com {
	root * /srv/www
	file_server
}

app.example.com {
	waf
	reverse_proxy localhost:3000
}
```

Then start it:

```sh
nginr run
```

Both sites now have HTTPS, as soon as their names point to your server. Certificates, redirects, HTTP/2 and WebSocket need no extra lines.

## AI gateway

Add `ai` to a site:

```nginr
ai.example.com {
	ai
}
```

Then add your models and make a key for your app:

```sh
nginr ai add anthropic      # asks for your key and keeps it encrypted
nginr ai add ollama         # models on your own machine
nginr ai key web            # a key for your app
```

Apps made for OpenAI or Anthropic work with every model. If one model is down, the next one can answer. Your real keys never leave the server. [Read the AI guide](docs/ai.md)

## Docker

Put a label on a container. nginr finds it, gets the certificate and shares visitors between its copies.

```yaml
services:
  app:
    image: my/app
    labels:
      nginr: app.example.com
```

The same works in [Kubernetes, Docker Swarm and Nomad](docs/platforms/README.md) <sup>experimental</sup>. To set up nginr itself, start with the [Docker guide](docs/platforms/docker.md).

## Web interface

Manage sites, AI and access in your browser. It is a plugin, so nothing is there until you add it.

```sh
sudo nginr add ui
```

<p align="center">
  <a href="docs/ui.md">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="assets/ui-dark.png">
      <source media="(prefers-color-scheme: light)" srcset="assets/ui-light.png">
      <img alt="The web interface of nginr with the traffic of three sites" src="assets/ui-light.png" width="830">
    </picture>
  </a>
</p>

[Set it up](docs/ui.md) or [try it on the website](https://svviitzerland.github.io/nginr/#interface).

## Coming from another server

| You use | What happens to your config |
|---|---|
| [nginx](docs/migrate/nginx.md) | `nginr adapt` converts it |
| [Caddy](docs/migrate/caddy.md) | Your `Caddyfile` mostly runs as it is |
| [Traefik](docs/migrate/traefik.md) | You keep using container labels, and need fewer of them |
| [ingress-nginx](docs/platforms/kubernetes.md#coming-from-ingress-nginx) | Most Ingresses stay as they are |
| [Nginx Proxy Manager](docs/migrate/nginx-proxy-manager.md), [Apache](docs/migrate/apache.md), [HAProxy](docs/migrate/haproxy.md) | A guide shows the old and the new way side by side |

You can [run both next to each other](docs/migrate/README.md#switching-without-downtime) and switch when you are ready.

## Documentation

| Topic | Guides |
|---|---|
| **Start** | [Install](docs/install.md) · [Commands](docs/commands.md) · [All features](docs/features.md) |
| **Web** | [Load balancing](docs/load-balancing.md) · [Security](docs/security.md) · [Tunnel](docs/tunnel.md) · [Mail proxy](docs/mail.md) · [Notifications](docs/notify.md) |
| **AI** | [AI gateway](docs/ai.md) · [Egress proxy](docs/egress.md) · [llms.txt](https://svviitzerland.github.io/nginr/llms.txt) |
| **Platforms** | [Docker](docs/platforms/docker.md) · [Kubernetes](docs/platforms/kubernetes.md) · [Swarm](docs/platforms/swarm.md) · [Nomad](docs/platforms/nomad.md) |
| **More** | [Web interface](docs/ui.md) · [Plugins](docs/plugins.md) · [Benchmarks](docs/benchmarks.md) · [Comparison](docs/comparison.md) |

Every directive and option is in the [reference](https://svviitzerland.github.io/nginr/docs/). Kubernetes, Swarm, Nomad, tunnel, mail proxy, notifications, the egress proxy and plugins are experimental, so how they are set up may still change.

## Contributing

nginr is young, and your feedback decides what comes next. [Open an issue](https://github.com/svviitzerland/nginr/issues) for a bug or an idea, or read [CONTRIBUTING.md](CONTRIBUTING.md) to work on the code. Please report security problems [in private](SECURITY.md).

## Credits

nginr has its own code and learned from [nginx](https://nginx.org), [Caddy](https://caddyserver.com), [Pingora](https://github.com/cloudflare/pingora), [Traefik](https://github.com/traefik/traefik), [LiteLLM](https://github.com/BerriAI/litellm) and [agentgateway](https://github.com/agentgateway/agentgateway). Thank you.

## License

[Apache 2.0](LICENSE)

<a href="https://rustyard.store/apps/nginr/"><img alt="Listed on Rustyard" src="https://rustyard.store/badge.svg"></a>
