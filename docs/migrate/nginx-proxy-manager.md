# From Nginx Proxy Manager

A proxy host is three lines in a file that you can copy, back up and put in Git. If you would rather click, there is a [web interface](../ui.md) too.

## Before and after

What you filled in:

| Field | Value |
|---|---|
| Domain Names | `app.example.com` |
| Scheme, Forward Hostname, Port | `http`, `192.168.1.10`, `3000` |
| Block Common Exploits | on |
| Websockets Support | on |
| SSL Certificate | Let's Encrypt |
| Force SSL, HTTP/2 Support | on |

What you write:

```nginr
app.example.com {
	waf
	reverse_proxy 192.168.1.10:3000
}
```

The certificate, the redirect to HTTPS, HTTP/2 and WebSocket are on by default.

## Side by side

| Nginx Proxy Manager | nginr |
|---|---|
| Proxy host to an `https` service with its own certificate | `reverse_proxy https://192.168.1.10:8443 { transport http { tls_insecure_skip_verify } }` |
| Custom location `/api` | `reverse_proxy /api/* 192.168.1.11:4000` |
| Cache Assets | `cache { ttl 10m }` |
| HSTS Enabled | `header Strict-Transport-Security "max-age=31536000"` |
| Access list, users | `basic_auth { alice <hash> }`, hash from `nginr hash-password` |
| Access list, addresses | `allow 192.168.0.0/16` and `deny all` |
| Redirection host | `old.com { redir https://new.com{uri} permanent }` |
| 404 host | `gone.com { respond 404 }` |
| Stream, TCP | `tcp/:25565 { proxy 192.168.1.10:25565 }` |
| Stream, UDP | `udp/:19132 { proxy 192.168.1.10:19132 }` |
| Wildcard certificate with a DNS challenge | `tls { dns cloudflare {$CF_TOKEN} }` |
| Custom certificate | `tls cert.pem key.pem` |
| Advanced tab, `auth_request` | `forward_auth` |

## A whole home server

```nginr
{
	email you@example.com
	acme_dns cloudflare {$CF_TOKEN}
}

(home) {
	allow private_ranges
	deny all
}

cloud.example.com {
	waf
	ban 10 in 1m for 1h
	request_body {
		max_size 10GB
	}
	reverse_proxy 192.168.1.10:8080
}

nas.example.com {
	import home
	reverse_proxy https://192.168.1.20:5001 {
		transport http {
			tls_insecure_skip_verify
		}
	}
}

status.example.com {
	import home
	status
}
```

With `acme_dns` the certificates are checked through DNS, so sites that are only reachable at home get real ones too.

Do your services run in Docker? Then you do not have to list them at all. See the labels in the [Traefik guide](traefik.md).

## Switching

Nginx Proxy Manager keeps its sites in `data/nginx/proxy_host/`, one file each. Look there if you forgot what you set. `nginr adapt` can not read these files well, because they are built from variables and includes.

Stop the old container, start nginr on ports 80 and 443 and keep the `data` folder until you are happy. The certificates are requested again on the first start.

## What nginr can not do (yet)

- An audit log page. Who changed what is in the log of nginr
- The Advanced tab. nginx directives do not work, look them up in the [nginx guide](nginx.md)
- DNS providers other than Cloudflare, Route 53, Hetzner, netcup and DuckDNS. For those there is [`dns httpreq`](caddy.md#a-wildcard)

[← All guides](../README.md)
