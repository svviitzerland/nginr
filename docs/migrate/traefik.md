# From Traefik

nginr reads container labels too. A container says which site it is, and nginr adds the route and the certificate. When the container stops, the site goes with it. Nothing has to be reloaded.

## Before and after

Traefik:

```yaml
services:
  traefik:
    image: traefik:v3
    command:
      - --providers.docker=true
      - --providers.docker.exposedbydefault=false
      - --entrypoints.web.address=:80
      - --entrypoints.websecure.address=:443
      - --entrypoints.web.http.redirections.entrypoint.to=websecure
      - --certificatesresolvers.le.acme.httpchallenge.entrypoint=web
      - --certificatesresolvers.le.acme.email=you@example.com
      - --certificatesresolvers.le.acme.storage=/letsencrypt/acme.json
    ports: ["80:80", "443:443"]
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
      - letsencrypt:/letsencrypt

  app:
    image: my/app
    labels:
      - traefik.enable=true
      - traefik.http.routers.app.rule=Host(`app.example.com`)
      - traefik.http.routers.app.entrypoints=websecure
      - traefik.http.routers.app.tls.certresolver=le
      - traefik.http.services.app.loadbalancer.server.port=3000

volumes:
  letsencrypt:
```

nginr:

```yaml
services:
  nginr:
    image: nginrhq/nginr
    ports: ["80:80", "443:443"]
    volumes:
      - ./config:/etc/nginr:ro
      - data:/data
    networks: [default, docker]

  # lets nginr list containers and nothing else
  docker:
    image: tecnativa/docker-socket-proxy
    environment:
      CONTAINERS: 1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    networks: [docker]

  app:
    image: my/app
    labels:
      nginr: app.example.com
      nginr.port: 3000

networks:
  docker:
    internal: true

volumes:
  data:
```

`config/Nginrfile`:

```nginr
{
	email you@example.com
	docker tcp://docker:2375
}
```

A file is in [docker/compose.labels.yaml](../../docker/compose.labels.yaml).

Whoever can write to the Docker socket controls the machine, and mounting it `:ro` does not change that. That is why a small proxy that only allows reading stands in between here. If nginr runs on the host itself, `docker` without an address uses the socket directly.

## Labels

Paste your old labels on the [website](https://svviitzerland.github.io/nginr/platforms/#from) and you get the new ones. The same labels work in Docker Swarm, and as tags in Nomad.

| Label | Meaning |
|---|---|
| `nginr: a.com, www.a.com` | The host names. A container without this label is ignored |
| `nginr.port: 3000` | The port inside the container. If not set, the lowest one the image exposes. In Swarm set it, unless the service publishes a port |
| `nginr.path: /api` | Only this path and what is below it |
| `nginr.strip-path: true` | Remove that path before the app sees the request |
| `nginr.import: guard, zip` | Use these snippets of the Nginrfile |
| `nginr.network: web` | The network to reach the container on, if there are several |

[All others](../platforms/README.md#options) work as well, so most middlewares are one label now. A second site of the same container has a number, such as `nginr.2` and `nginr.2.port`.

Containers with the same host share the load. With different paths they share the site. A container that has a health check gets requests once it is healthy, or if there is no healthy one.

## Middlewares are labels or snippets

For one app write a label, such as `nginr.limit-rps: 100`. For many apps write a snippet once.

Traefik:

```yaml
labels:
  - traefik.http.middlewares.limit.ratelimit.average=100
  - traefik.http.middlewares.zip.compress=true
  - traefik.http.routers.app.middlewares=limit,zip
```

nginr, in the Nginrfile:

```nginr
{
	docker tcp://docker:2375
}

(guard) {
	rate_limit 100r/s
	waf
}

(zip) {
	encode
}
```

On the container:

```yaml
labels:
  nginr: app.example.com
  nginr.import: guard, zip
```

| Traefik middleware | nginr |
|---|---|
| `BasicAuth` | `nginr.auth-users: alice:<hash>`, or `basic_auth { alice <hash> }` |
| `ForwardAuth` | `forward_auth authelia:9091 { uri /api/authz/forward-auth }` |
| `RateLimit` | `nginr.limit-rps: 100`, or `rate_limit 100r/s burst 50` |
| `IPAllowList` | `nginr.allowlist-source-range: 10.0.0.0/8`, or `allow 10.0.0.0/8` and `deny all` |
| `Compress` | `nginr.compress: true`, or `encode` |
| `Headers` | `header X-Frame-Options DENY` |
| `StripPrefix` | `nginr.strip-path: true`, or `uri strip_prefix /api` |
| `RedirectRegex` | `redir` with a `path_regexp` matcher |
| `RedirectScheme` | nothing, it is the default |
| `Buffering` | `nginr.proxy-body-size: 10m`, or `request_body { max_size 10MB }` |
| `Retry` | `lb_retries 2` in `reverse_proxy` |
| `InFlightReq` | `nginr.limit-connections: 10` |
| `Mirroring` of a service | `nginr.mirror-target: http://app2:3000` |
| `Errors` | `handle_errors` |
| `sticky.cookie` of a service | `nginr.affinity: cookie`, or `lb_policy sticky` in `reverse_proxy` |
| `tls.options` with `clientAuth` | `tls { client_auth { trust_pool file ca.pem } }` |

## Services outside Docker

The file provider becomes a plain site.

```nginr
nas.example.com {
	reverse_proxy https://192.168.1.20:5001 {
		transport http {
			tls_insecure_skip_verify
		}
	}
}
```

## The rest

| Traefik | nginr |
|---|---|
| `certificatesResolvers.x.acme.dnsChallenge.provider=cloudflare` | `acme_dns cloudflare {$CF_TOKEN}` in the global options |
| `entryPoints.x.proxyProtocol.trustedIPs` | `proxy_protocol 10.0.0.0/8` |
| `entryPoints.x.forwardedHeaders.trustedIPs` | `trusted_proxies 10.0.0.0/8` |
| TCP router with `HostSNI(*)` | `tcp/:5432 { proxy db:5432 }` |
| TCP router with ``HostSNI(`a.com`)`` and `tls.passthrough` | `tcp/:443 { sni a.com { proxy app:443 } }` |
| UDP router | `udp/:53 { proxy dns:53 }` |
| dashboard | `status` on a site of yours, behind `basic_auth` or `allow` |
| `metrics.prometheus` | `metrics` on a site, or the admin API |
| CrowdSec plugin | `crowdsec http://crowdsec:8080 {$CROWDSEC_KEY}` |

Response caching, the firewall and automatic bans are part of nginr as well: `cache`, `waf` and `ban`.

## What nginr can not do (yet)

* IngressRoute and Middleware of [Kubernetes](../platforms/kubernetes.md). Ingress and the Gateway API work
* Consul, ECS and key value stores as a source of routes. A [name or a list](../platforms/README.md#a-name-for-all-copies) covers most of them
* Several nginr that share certificates outside of Kubernetes
* Circuit breaker
