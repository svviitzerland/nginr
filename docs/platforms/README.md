# Platforms

Put one line on your app. nginr finds it, gets the certificate, and removes the site when the app is gone. It works the same in Docker, Kubernetes, Docker Swarm and Nomad.

## Choose your platform

| Platform | The line on your app | Turn it on |
|---|---|---|
| [Docker, Compose, Podman](docker.md) | `nginr: app.example.com` as a label | `docker` |
| [Docker Swarm](swarm.md) <sup>experimental</sup> | The same label, below `deploy` | `docker` on a manager |
| [Nomad](nomad.md) <sup>experimental</sup> | `"nginr=app.example.com"` as a tag | `nomad` |
| [Kubernetes](kubernetes.md) <sup>experimental</sup> | `nginr/host: app.example.com` as an annotation | [Helm chart](kubernetes.md) |
| Anything else <sup>experimental</sup> | A [list](#a-list-of-apps) or a [name](#a-name-for-all-copies) | `apps`, or `resolve` |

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
| `load-balance` | `smart`, `round_robin`, `least_conn` or `ip_hash`, as in [load balancing](../load-balancing.md) |
| `canary`, `canary-weight` | This is a new version, and its share of requests |
| `mirror-target` | A copy of each request goes to a second app |
| `import` | Snippets from your Nginrfile, for everything else |

Apps with the same host and path share the visitors. If their options differ, what keeps people out counts for all of them.

### Several sites for one app

Number the others:

```yaml
labels:
  nginr: app.example.com
  nginr.port: 3000
  nginr.2: admin.example.com
  nginr.2.port: 9000
```

### When something is wrong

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

## Coming from another server

- **Traefik.** Paste your labels on the [website](https://svviitzerland.github.io/nginr/platforms/#from) and you get those for nginr. The [guide](../migrate/traefik.md) has the rest
- **ingress-nginx.** nginr reads its annotations, so [your Ingresses can stay](kubernetes.md#coming-from-ingress-nginx)

## Limits

- Limits for each visitor, bans and the cache are counted in each nginr
- Several nginr share their certificates only in Kubernetes (yet)

[← All guides](../README.md)
