# Where your apps run

You put one line on your app. nginr finds it, gets the certificate, and removes the site when the app is gone. The line is the same in Docker, Docker Swarm, Nomad and Kubernetes.

| Place | How you write it | Turn it on |
|---|---|---|
| Docker, Compose, Podman | `nginr: app.example.com` as a label | `docker` |
| Docker Swarm (experimental) | The same label, below `deploy` | `docker` on a manager |
| Nomad (experimental) | `"nginr=app.example.com"` as a tag | `nomad` |
| Kubernetes (experimental) | `nginr/host: app.example.com` as an annotation | [Helm chart](#kubernetes) |
| Anything else (experimental) | A [list](#a-list-of-apps) or a [name](#a-name-for-all-copies) | `apps`, or `resolve` |

The [page on the website](https://svviitzerland.github.io/nginr/platforms/) has recipes to copy, every option, and turns labels of Traefik into those of nginr.

## Options

They mean the same everywhere. With labels and tags it is `nginr.limit-rps`, in Kubernetes `nginr/limit-rps`.

| Option | Meaning |
|---|---|
| `nginr`, in Kubernetes `nginr/host` | Host names, separated by commas |
| `port` | Where the app listens. If not set, the lowest port that is known, and in Kubernetes the first one of the Service |
| `path` | Only this path and what is below it |
| `strip-path` | `true` removes that path from the request |
| `tls` | `off` for plain HTTP, `internal` for a certificate that nginr signs itself |
| `waf` | `on`, or `detect` to only log |
| `limit-rps`, `limit-connections` | Requests a second, or at the same time, for each visitor |
| `allowlist-source-range` | Only these networks |
| `auth-users` | Names and passwords as `htpasswd -nB` makes them |
| `auth-url`, `auth-signin` | A login page such as Authelia or oauth2-proxy |
| `cache`, `compress` | How long answers are kept, and `true` to make them smaller |
| `proxy-body-size` | The largest upload |
| `affinity` | `cookie` keeps a visitor at one copy |
| `load-balance` | `smart`, `round_robin`, `least_conn` or `ip_hash`, as in [load balancing](load-balancing.md) |
| `canary`, `canary-weight` | This is a new version, and its share of requests |
| `mirror-target` | A copy of each request goes to a second app |
| `import` | Snippets from your Nginrfile, for everything else |

Apps with the same host and path share the visitors. If their options differ, what keeps people out counts for all of them.

An app can have more than one site. Number the others:

```yaml
labels:
  nginr: app.example.com
  nginr.port: 3000
  nginr.2: admin.example.com
  nginr.2.port: 9000
```

A label can not hold directives, so an app can pick from what you allow and nothing more. A host that is in the Nginrfile stays with the Nginrfile. An option that protects something and can not be done, or a snippet that does not exist, answers 503 and never opens the app. With a wrong `port`, `tls` or network the app is not served either. The log says why. A misspelled name of an option is only a line in the log, so look there after a change.

## Popular apps

These were tried with labels. Jellyfin, Open WebUI and code-server work with the host name alone. The others need this:

| App | Port | What it needs |
|---|---|---|
| Home Assistant | 8123 | In its HTTP settings `use_x_forwarded_for`, and nginr in `trusted_proxies` |
| n8n | 5678 | `N8N_WEBHOOK_URL=https://n8n.example.com/` and `N8N_PROXY_HOPS=1` |
| Portainer | 9443 | `nginr.port: 9443` and `nginr.backend-protocol: HTTPS` |
| Keycloak | 8080 | `KC_HTTP_ENABLED=true`, `KC_PROXY_HEADERS=xforwarded` and `KC_HOSTNAME` |
| Jenkins below a path | 8080 | `nginr.path: /jenkins` and `JENKINS_OPTS=--prefix=/jenkins` |
| phpMyAdmin below a path | 80 | `nginr.path: /pma`, `nginr.strip-path: true` and `PMA_ABSOLUTE_URI` with the whole address |
| Mattermost | 8065 | `MM_SERVICESETTINGS_SITEURL` with the whole address |
| ntfy | 80 | `NTFY_BEHIND_PROXY=true` and `NTFY_BASE_URL` with the whole address |
| Pi-hole | 80 | `nginr.port: 80`, since its lowest port is the one for DNS |
| Vaultwarden | 80 | `DOMAIN` with the whole address |
| Nextcloud | 80 | The name in `NEXTCLOUD_TRUSTED_DOMAINS`, and `OVERWRITEPROTOCOL=https` |

Jellyfin only sees the addresses of visitors if nginr is in its Known Proxies. Open WebUI needs `WEBUI_URL` for a login with OAuth.

## Docker

```yaml
services:
  app:
    image: my/app
    networks: [apps]
    labels:
      nginr: app.example.com
      nginr.port: 3000
networks:
  apps: { external: true }
```

Without Compose it is the same:

```sh
docker run -d --network apps --label nginr=app.example.com --label nginr.port=3000 my/app
```

nginr has to share a network with the app, or the app publishes its port. The [compose file](../docker/compose.labels.yaml) starts nginr and makes the network `apps`. Whoever can write to the Docker socket controls the machine, so a small proxy that only allows reading stands in between. With several networks `nginr.network` says which one to use.

A copy whose health check fails, or is not done (yet), only gets visitors if there is no healthy one. So a slow or wrong health check does not take your site away.

## Docker Swarm

```yaml
services:
  app:
    image: my/app
    networks: [apps]
    deploy:
      replicas: 3
      labels:
        nginr: app.example.com
        nginr.port: 3000
networks:
  apps: { external: true }
```

The [stack file](../docker/swarm.yaml) starts nginr on a manager and makes the network `apps`. nginr sends visitors to the tasks themselves and not to the address of the service, so sessions, retries and health work for each of them. If nginr runs outside of Swarm it uses the published port.

Run one nginr. Several do not share their certificates outside of Kubernetes (yet).

## Nomad

```hcl
service {
  provider = "nomad"
  name     = "my-app"
  port     = "http"
  tags     = ["nginr=app.example.com", "nginr.limit-rps=10"]
}
```

You need no Consul. The [job file](../docker/nginr.nomad.hcl) starts nginr, which asks Nomad through the socket every job has. Outside of Nomad write the address:

```nginr
{
	nomad https://10.0.0.1:4646 {
		token_file /etc/nginr/nomad.token
		ca_file /etc/nginr/nomad-ca.pem
		namespace web
	}
}
```

Nomad lists an instance as soon as it starts. nginr waits until Nomad says it is healthy, so a new version gets no visitors before it can answer. For that the token needs `read-job`.

## Kubernetes

```sh
helm install nginr oci://ghcr.io/svviitzerland/charts/nginr -n nginr --create-namespace \
  --set-string config.global="email you@example.com"
kubectl annotate service my-app nginr/host=app.example.com
```

You need no Ingress and no cert-manager. `nginr/tls-secret` uses a certificate from a Secret. Do you not want that everybody who can change a Service can put it online? Set `serviceAnnotations: false`.

`host`, `port`, `path` and `tls` are for a Service. An Ingress or a route says these itself.

### Gateway API

Install the Gateway API and set `gatewayApi.createClass: true`. HTTPRoute, GRPCRoute, TLSRoute, TCPRoute and UDPRoute work, with ReferenceGrant and the status on every object.

A listener can leave its certificates to nginr. Each host name of a route gets one, so you do not need a listener per name:

```yaml
listeners:
  - name: https
    port: 443
    protocol: HTTPS
    tls:
      options:
        svviitzerland.github.io/certificate: auto
```

Ports of listeners open by themselves on the Service of nginr and close again when the Gateway is gone. Set `gatewayApi.openPorts: false` if you want to do that yourself. TLSRoute and HTTPS can share port 443, as long as their names differ.

nginr is run against the official conformance tests of the Gateway API. What is left are the points below and names that two Gateways serve at once.

All Gateways share the address of nginr, so you pay for one load balancer. The oldest Gateway that serves a host name keeps it. A route of another namespace can not take it over.

A CORS filter that allows every origin with `*` never allows credentials, whatever `allowCredentials` says.

Copies of requests, ListenerSet, BackendTLSPolicy, client certificates, filters for a single backend and TLSRoute that ends TLS work too. A TLSRoute that ends TLS can not ask its app over TLS (yet). If a BackendTLSPolicy wants that, the connection is closed and nothing goes out in the clear. An external login works over HTTP and not over gRPC. The options of nginr go on an HTTPRoute or a GRPCRoute as well, but not those for what the route says itself, such as `strip-path`, `canary` and `backend-protocol`.

Not there (yet) is ExtensionRef. A route that uses it is refused.

### Several replicas

The chart starts two. They share certificates through Secrets in the namespace of nginr: one replica orders and all of them can answer the CA. What nginr signs itself, for `tls internal` and the egress proxy, is the same on all of them. No shared disk and no database.

A new pod counts as ready once it has read the cluster, so an update does not answer 404 on the way. `nginr health --ready` asks for that.

nginr reads the Secrets of the namespaces it serves. Set `namespaces` to those it should see. All values are in [values.yaml](../charts/nginr/values.yaml). For the way out of the cluster there is the [egress proxy](egress.md).

### More than one nginr

Give each its own classes, and its own namespace to live in:

```sh
helm install nginr-b oci://ghcr.io/svviitzerland/charts/nginr -n nginr-b --create-namespace \
  --set "ingressClass.names={nginr-b}" --set serviceAnnotations=false \
  --set gatewayApi.createClass=true --set "gatewayApi.classes={nginr-b}"
```

| Value of the chart | In the `kubernetes` block | Meaning |
|---|---|---|
| `gatewayApi.classes` | `gateway_class <names>` or `off` | Only Gateways of these classes, or none. All classes of nginr if not set, so set it for each nginr |
| `publish` | `publish <addresses>` or `off` | The address that Ingresses and Gateways show. That of its own Service if not set. With `off` nginr writes none |

Every nginr serves a Service with `nginr/host`, so only one of them should have `serviceAnnotations`.

## A name for all copies

Many places have a name that leads to every copy of an app, for example a scaled service in Compose, ECS and Fly.

```nginr
app.example.com {
	reverse_proxy my-app.internal:3000 {
		resolve
	}
}
```

nginr looks it up every five seconds, or as often as you say with `resolve 30s`. Each address gets its share, and one that is dead is left out. If the name server is away, the last addresses stay in use.

## A list of apps

For a script, an autoscaling group or a control plane of your own.

```nginr
{
	apps /etc/nginr/apps.json
}
```

```json
[
  { "host": "app.example.com", "to": ["10.0.0.5:3000", "10.0.0.6:3000"], "limit-rps": 10 }
]
```

A change of the file counts within a second or so. With an address such as `apps https://10.0.0.1/apps.json` nginr asks every ten seconds. `every`, `token_file` and `ca_file` can be set in a block. If the list can not be read, the last good one stays in use.

## Coming from Traefik

Paste your labels on the [website](https://svviitzerland.github.io/nginr/platforms/#from) and you get those for nginr. The [guide](migrate/traefik.md) has the rest.

## Coming from ingress-nginx

ingress-nginx is retired. nginr reads its annotations, so your Ingresses can stay as they are.

1. Install nginr beside it with `--set "ingressClass.names={nginr,nginx}" --set "publish={off}"`. Both serve the same Ingresses now, and only ingress-nginx writes its address on them, so external-dns moves nobody
2. Try your sites against the address of nginr with `curl --resolve app.example.com:443:<address>`
3. Look for `kubernetes:` in the logs of nginr. It says which annotation it can not do
4. Point your DNS at nginr, wait, and remove ingress-nginx. If external-dns does that for you, do step 5 first
5. Run `helm upgrade` without `publish`, so that the Ingresses show the address of nginr

Nearly all annotations work, and `configuration-snippet` as long as it only sets headers. A path with `server-snippet`, `auth-snippet`, `stream-snippet` or `modsecurity-snippet` answers 503 until you change it. Put what they did into `config.sites` of the chart and use `nginr/import`. If you know that you do not need one, name it in `nginr/ignore`.

Settings for buffers, ciphers and kept connections do nothing in nginr, since there is nothing to choose. The log says so once.

New Ingresses use `ingressClassName: nginr`. A host under `tls` with a `secretName` uses that Secret. Without one nginr gets the certificate itself. An Ingress with `force-ssl-redirect` and no `tls` gets a certificate that nginr signs itself, and browsers warn about it. Add `tls` for a real one.

## Limits

* Limits for each visitor, bans and the cache are counted in each nginr
* Several nginr share their certificates only in Kubernetes (yet)
