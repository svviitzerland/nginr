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

| Label | Meaning |
|---|---|
| `nginr: a.com, www.a.com` | The host names. A container without this label is ignored |
| `nginr.port: 3000` | The port inside the container. Not needed if the image exposes only one |
| `nginr.path: /api` | Only this path and what is below it |
| `nginr.strip_path: true` | Remove that path before the app sees the request |
| `nginr.import: guard, zip` | Use these snippets of the Nginrfile |
| `nginr.network: web` | The network to reach the container on, if there are several |

Containers with the same host share the load. With different paths they share the site. A container that has a health check gets requests once it is healthy.

A container that asks for a snippet that does not exist is not served, because the snippet could be the one that keeps people out. The log says so.

If a host is in the Nginrfile as well, the file wins. A label can not hold directives, so a container can pick from what you allow and nothing more.

## Middlewares are snippets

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
| `BasicAuth` | `basic_auth { alice <hash> }` |
| `ForwardAuth` | `forward_auth authelia:9091 { uri /api/authz/forward-auth }` |
| `RateLimit` | `rate_limit 100r/s burst 50` |
| `IPAllowList` | `allow 10.0.0.0/8` and `deny all` |
| `Compress` | `encode` |
| `Headers` | `header X-Frame-Options DENY` |
| `StripPrefix` | `nginr.strip_path: true`, or `uri strip_prefix /api` |
| `RedirectRegex` | `redir` with a `path_regexp` matcher |
| `RedirectScheme` | nothing, it is the default |
| `Buffering` | `request_body { max_size 10MB }` |
| `Retry` | `lb_retries 2` in `reverse_proxy` |
| `InFlightReq` | `max_conns` per upstream |
| `Errors` | `handle_errors` |
| `sticky.cookie` of a service | `lb_policy sticky` in `reverse_proxy` |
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

* Several ports or paths for one container. Write a site in the Nginrfile for the second one
* IngressRoute and Middleware of [Kubernetes](../kubernetes.md). Ingress and the Gateway API work
* Swarm services, Nomad, Consul, ECS and key value stores as a source of routes
* Circuit breaker, mirroring, plugins
