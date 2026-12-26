<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/banner-light.svg">
    <img alt="nginr" src="assets/banner-light.svg" width="560">
  </picture>
</p>

<h3 align="center">Fast as nginx. Easy as Caddy. Secure for web and AI.</h3>

<p align="center">A web server, reverse proxy, load balancer and AI gateway in Rust.</p>

<p align="center">
  <a href="https://svviitzerland.github.io/nginr/">Website</a> ·
  <a href="https://svviitzerland.github.io/nginr/docs/">Docs</a> ·
  <a href="#install">Install</a> ·
  <a href="#same-traffic-far-less-cpu">Benchmarks</a> ·
  <a href="#side-by-side">Comparison</a> ·
  <a href="docs/README.md">Guides</a>
</p>

<p align="center">
  <img alt="License" src="https://img.shields.io/badge/license-Apache--2.0-B7410E">
  <a href="https://github.com/svviitzerland/nginr/releases"><img alt="Release" src="https://img.shields.io/github/v/release/svviitzerland/nginr?color=B7410E"></a>
  <a href="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/svviitzerland/nginr/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <img alt="Rust" src="https://img.shields.io/badge/rust-2024-B7410E?logo=rust">
  <img alt="Status" src="https://img.shields.io/badge/status-early-555">
  <a href="https://rustyard.store/apps/nginr/"><img alt="Listed on Rustyard" src="https://rustyard.store/badge.svg"></a>
  <a href="https://deepwiki.com/svviitzerland/nginr"><img alt="Ask DeepWiki" src="https://img.shields.io/badge/Ask-DeepWiki-blue.svg?logo=data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAACwAAAAyCAYAAAAnWDnqAAAAAXNSR0IArs4c6QAAA05JREFUaEPtmUtyEzEQhtWTQyQLHNak2AB7ZnyXZMEjXMGeK/AIi+QuHrMnbChYY7MIh8g01fJoopFb0uhhEqqcbWTp06/uv1saEDv4O3n3dV60RfP947Mm9/SQc0ICFQgzfc4CYZoTPAswgSJCCUJUnAAoRHOAUOcATwbmVLWdGoH//PB8mnKqScAhsD0kYP3j/Yt5LPQe2KvcXmGvRHcDnpxfL2zOYJ1mFwrryWTz0advv1Ut4CJgf5uhDuDj5eUcAUoahrdY/56ebRWeraTjMt/00Sh3UDtjgHtQNHwcRGOC98BJEAEymycmYcWwOprTgcB6VZ5JK5TAJ+fXGLBm3FDAmn6oPPjR4rKCAoJCal2eAiQp2x0vxTPB3ALO2CRkwmDy5WohzBDwSEFKRwPbknEggCPB/imwrycgxX2NzoMCHhPkDwqYMr9tRcP5qNrMZHkVnOjRMWwLCcr8ohBVb1OMjxLwGCvjTikrsBOiA6fNyCrm8V1rP93iVPpwaE+gO0SsWmPiXB+jikdf6SizrT5qKasx5j8ABbHpFTx+vFXp9EnYQmLx02h1QTTrl6eDqxLnGjporxl3NL3agEvXdT0WmEost648sQOYAeJS9Q7bfUVoMGnjo4AZdUMQku50McDcMWcBPvr0SzbTAFDfvJqwLzgxwATnCgnp4wDl6Aa+Ax283gghmj+vj7feE2KBBRMW3FzOpLOADl0Isb5587h/U4gGvkt5v60Z1VLG8BhYjbzRwyQZemwAd6cCR5/XFWLYZRIMpX39AR0tjaGGiGzLVyhse5C9RKC6ai42ppWPKiBagOvaYk8lO7DajerabOZP46Lby5wKjw1HCRx7p9sVMOWGzb/vA1hwiWc6jm3MvQDTogQkiqIhJV0nBQBTU+3okKCFDy9WwferkHjtxib7t3xIUQtHxnIwtx4mpg26/HfwVNVDb4oI9RHmx5WGelRVlrtiw43zboCLaxv46AZeB3IlTkwouebTr1y2NjSpHz68WNFjHvupy3q8TFn3Hos2IAk4Ju5dCo8B3wP7VPr/FGaKiG+T+v+TQqIrOqMTL1VdWV1DdmcbO8KXBz6esmYWYKPwDL5b5FA1a0hwapHiom0r/cKaoqr+27/XcrS5UwSMbQAAAABJRU5ErkJggg=="></a>
</p>

<p align="center">
  <a href="https://svviitzerland.github.io/nginr/"><img alt="Visitors and apps that use AI pass through nginr, to three apps in orange and three AI models in blue" src="assets/machine.gif" width="830"></a>
</p>

nginr is said "engine rust". In the picture orange is the web and blue is AI, and both take the same door.

One small file covers both.

```nginr
app.example.com {
	reverse_proxy localhost:3000
}

ai.example.com {
	ai
}
```

The first site puts your app behind HTTPS. The second is one address for Claude, GPT, Ollama and the rest.

Many good projects showed how each part is done best. nginr puts those ideas into one small binary, with its own code.

* **Fast, from nginx:** one worker per CPU core, each with its own connections and file cache, so a busy core never holds up another.
* **Easy, from Caddy:** HTTPS is automatic. The config is a few readable lines, and errors tell you the file and line.
* **Memory safe, from Pingora:** Cloudflare moved from nginx to a proxy in Rust. nginr is in Rust as well, with safe defaults on top.
* **Finds your apps, from Traefik:** one line on a container gives it a site with a certificate.
* **One door for AI, from LiteLLM and agentgateway:** one address for all models, a key for each app, and the next model answers when one is down.

## Install

Linux and macOS, x86_64 and ARM64.

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

Try it right away. This serves the folder you are in on `localhost:8080`.

```sh
nginr file-server --root . --browse
```

For your own sites start `nginr run` and add them by command, live at once and with HTTPS.

```sh
nginr site add example.com /srv/www
nginr site add app.example.com localhost:3000
```

Or write an `Nginrfile` like the one above, which can do everything. Docker, Kubernetes, systemd and other ways are in the [install guide](docs/install.md). To let an AI write it, give it [llms.txt](https://svviitzerland.github.io/nginr/llms.txt).

## For the web

The three lines for `app.example.com` are all you write. The certificate, its renewal, the redirect, HTTP/2, WebSockets and the forwarded headers are all there.

<details>
<summary><b>The same app in nginx</b></summary>

<br>

```nginx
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

    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

Then you set up Certbot, and hope the renewal still works in three months.

</details>

Just for a moment it works without a file and without anything running.

```sh
nginr reverse-proxy --from example.com --to localhost:3000
```

Is the app at home, behind a router? [`nginr tunnel`](docs/tunnel.md) <sup>experimental</sup> makes it reachable through your server, with no port to open. And [`notify`](docs/notify.md) <sup>experimental</sup> tells you on Telegram, Discord and others when an app is down or a certificate runs out.

## For AI

The word `ai` is all you write. Then add your models and generate a key for each app.

```sh
nginr ai add anthropic      # asks for your key and keeps it encrypted
nginr ai add ollama         # the model on your own machine
nginr ai key web            # generates a key for your app
```

Point your app at nginr. It keeps the SDK it has.

```sh
export OPENAI_BASE_URL=https://ai.example.com/v1
export OPENAI_API_KEY=nginr-...
```

The real keys stay on the server, and each app gets its own, with a limit if you want one. An app made for OpenAI can use Claude and the other way round. If one model is down, the next one answers. [How it works](docs/ai.md)

## Where your apps run

You do not have to list your apps. Put one line on each, and nginr finds it, gets the certificate and shares the visitors between its copies.

| | The line on your app |
|---|---|
| [Docker and Compose](docs/platforms/docker.md) | `nginr: app.example.com` as a label |
| [Docker Swarm](docs/platforms/swarm.md) <sup>experimental</sup> | The same label, below `deploy` |
| [Nomad](docs/platforms/nomad.md) <sup>experimental</sup> | `nginr=app.example.com` as a tag |
| [Kubernetes](docs/platforms/kubernetes.md) <sup>experimental</sup> | `nginr/host: app.example.com` on a Service, or an Ingress or the Gateway API |

Limits, logins and the firewall are one more line each, and [the same everywhere](docs/platforms/README.md). You can also [copy a recipe](https://svviitzerland.github.io/nginr/platforms/) from the website.

## Rather click than type?

There is a web interface for your sites, your AI and who gets in. It is a plugin, so there is no page and no login on your server until you add it.

```sh
sudo nginr add ui
nginr ui password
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

Write `ui` into a site of its own and open it. [How it works](docs/ui.md), or [try it on the website](https://svviitzerland.github.io/nginr/#interface).

## Same traffic, far less CPU

Easy usually costs speed. So we gave three identical machines with a single CPU the same traffic at the same moment, and kept turning it up.

**At 100,000 requests per second, nginx uses 88% of its CPU. nginr uses 55%.** Caddy stopped keeping up at 17,000 and nginx at 117,000. nginr still answered 193,000.

![Requests answered, p99 latency, CPU and memory over HTTP](assets/bench-static.png)

With HTTPS it is the same story. nginx stopped keeping up at 83,000 and nginr still answered 131,000.

![Requests answered, p99 latency, CPU and memory over HTTPS](assets/bench-tls.png)

And with HTTP/3. nginx stopped at 111,000 and nginr answered 181,000.

![Requests answered, p99 latency, CPU and memory over HTTP/3](assets/bench-h3.png)

You can use that headroom for a smaller server, or for the day your site is on the front page.

<details>
<summary><b>All the numbers against nginx and Caddy</b></summary>

<br>

Requests per second unless noted, on a 4 vCPU AWS Graviton3 server.

| Test | **nginr** | nginx 1.31 | Caddy 2 | vs nginx |
|---|---:|---:|---:|---:|
| Static file, 1 KB | **714k** | 398k | 56k | 1.8x |
| Static file with access log | **610k** | 382k | 41k | 1.6x |
| Static file, 10k connections | **552k** | 316k | 48k | 1.7x |
| HTTPS, HTTP/1.1 | **528k** | 295k | 61k | 1.8x |
| HTTPS, HTTP/2 | **1.27M** | 459k | 29k | 2.8x |
| HTTPS, HTTP/3 | **741k** | 430k | 32k | 1.7x |
| New TLS connections | **18.0k** | 9.3k | 7.5k | 1.9x |
| Reverse proxy | **280k** | 244k | 31k | 1.15x |
| Reverse proxy, HTTP/3 | **271k** | 235k | 17k | 1.15x |
| gzip JSON | **693k** | 47k | 29k | 15x |
| Memory, idle | **42 MB** | 115 MB | 45 MB | 2.8x less |
| Memory, HTTPS load | **46 MB** | 123 MB | 68 MB | 2.7x less |
| Memory, 10k connections | **66 MB** | 120 MB | 507 MB | 1.8x less |
| Memory, HTTP/3 load | **79 MB** | 190 MB | 142 MB | 2.4x less |

nginr compresses a file once and reuses the result, while nginx and Caddy compress on every request. That is the whole gzip gap.

</details>

### The same for AI

We put nginr next to other AI gateways on the same four cores, with a stand-in for the model that answers at once. So this is only the work of the gateway.

| | **nginr** | agentgateway | Bifrost | LiteLLM |
|---|---:|---:|---:|---:|
| Requests per second | **58.0k** | 19.1k | 5.3k | 1.7k |
| CPU per request | **0.06 ms** | 0.20 ms | 0.72 ms | 1.21 ms |
| Memory | **30 MB** | 39 MB | 780 MB | 4.5 GB |
| Wait for the first word, 2,000 streams at once, p99 | **2 ms** | 21 ms | 2.6 s | 368 ms |

With very long prompts nginr and agentgateway are level in speed. LiteLLM is measured with its Rust gateway.

How we measured, and what to keep in mind, is in the [benchmarks](docs/benchmarks.md).

## Safe on the first day

Break-ins are often not clever. Somebody left `.git` readable, or a rule for `/admin` that `//admin` walks around. In nginr both are closed before you write a line of config.

And when the bots come, there are two more words.

```nginr
app.example.com {
	waf
	ban 10 in 1m for 1h
	reverse_proxy localhost:3000
}
```

`waf` stops SQL injection, XSS and other common attacks. `ban` locks out clients that keep failing. No filter catches everything, so we [publish what ours misses](docs/security.md#the-firewall) too.

## Side by side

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

## Keep the server you have, for now

You do not have to decide today. nginr runs next to your current server on another port, you compare the answers, and you switch when you are sure. To go back, start the old one again. [This is how](docs/migrate/README.md#switching-without-downtime).

* **From nginx**, `nginr adapt` converts your config. [Guide](docs/migrate/nginx.md)
* **From Caddy**, your `Caddyfile` mostly runs as it is. [Guide](docs/migrate/caddy.md)
* **From Traefik**, you keep container labels and need fewer of them. [Guide](docs/migrate/traefik.md)
* **From ingress-nginx**, your Ingresses stay as they are. [Guide](docs/platforms/kubernetes.md#coming-from-ingress-nginx)
* **From somewhere else**, there are guides for [Nginx Proxy Manager](docs/migrate/nginx-proxy-manager.md), [Apache](docs/migrate/apache.md) and [HAProxy](docs/migrate/haproxy.md)

nginr is young, so every guide also lists what it can not do yet. If something you need is on that list, [tell us](https://github.com/svviitzerland/nginr/issues). That decides what we build next.

## Go deeper

<table>
  <tr>
    <td width="33%" valign="top"><b><a href="docs/features.md">Features</a></b><br>Static files, PHP, caching, TCP, UDP, HTTP/3 and more, all built in.</td>
    <td width="33%" valign="top"><b><a href="docs/load-balancing.md">Load balancing</a></b><br>Which copy of your app gets the next visitor, and what happens when one is slow or down.</td>
    <td width="33%" valign="top"><b><a href="docs/security.md">Security</a></b><br>What is protected from the start, and how much the firewall catches.</td>
  </tr>
  <tr>
    <td width="33%" valign="top"><b><a href="docs/ai.md">AI</a></b><br>Claude, GPT, Ollama and others behind one address, with keys and limits.</td>
    <td width="33%" valign="top"><b><a href="docs/ui.md">Web interface</a></b><br>Sites, AI, safety and users in your browser, only if you add it.</td>
    <td width="33%" valign="top"><b><a href="docs/commands.md">Commands</a></b><br>Check a config, reload it or swap the binary without dropping a connection.</td>
  </tr>
  <tr>
    <td width="33%" valign="top"><b><a href="docs/plugins.md">Plugins</a></b> <sup>experimental</sup><br>Login with Google, certificates through your DNS provider and more.</td>
    <td width="33%" valign="top"><b><a href="docs/install.md">Install</a></b><br>Docker, Kubernetes, systemd and by hand.</td>
    <td width="33%" valign="top"><b><a href="https://svviitzerland.github.io/nginr/docs/">Every directive</a></b><br>The full reference, with a short example for each part.</td>
  </tr>
</table>

## Credits

nginr stands on the shoulders of [nginx](https://nginx.org), [Caddy](https://caddyserver.com), [Pingora](https://github.com/cloudflare/pingora), [Traefik](https://github.com/traefik/traefik), [LiteLLM](https://github.com/BerriAI/litellm) and [agentgateway](https://github.com/agentgateway/agentgateway). Their code and their users taught us what to build. Thank you.

## License

[Apache 2.0](LICENSE), the same license as Caddy and Pingora.
