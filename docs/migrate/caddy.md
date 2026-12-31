# From Caddy

nginr reads the Caddyfile syntax, so most files run as they are.

## Check your config

```sh
nginr validate --config /etc/caddy/Caddyfile
```

Site addresses, automatic HTTPS, matchers, snippets, `import`, placeholders, `{$ENV}` and the order of directives work the way you know them. What nginr does not know it refuses, with the file and the line. It does not skip options in silence.

In a folder without a `Nginrfile`, `nginr run` picks up the `Caddyfile`.

## Side by side

| Caddy | nginr |
|---|---|
| `caddy run` | `nginr run` |
| `caddy reload` | `nginr reload` |
| `caddy validate` | `nginr validate` |
| `caddy fmt --overwrite` | `nginr fmt --overwrite` |
| `caddy trust` | `nginr trust` |
| `caddy hash-password` | `nginr hash-password` |
| `caddy file-server --root .` | `nginr file-server --root .` |
| `caddy upgrade` | `nginr upgrade`, which swaps the running process for the installed binary |
| plugin `caddy-ratelimit` | `rate_limit 100r/s`, built in |
| plugin `cache-handler` | `cache`, built in |
| plugin `coraza-caddy` | `waf`, built in, with its own rules and not the OWASP Core Rule Set |
| plugin `caddy-l4` | `tcp/:5432 { proxy db:5432 }` and `udp/:53 { proxy dns:53 }`, built in. `sni a.com { proxy app:443 }` chooses by TLS name |
| plugin `caddy-docker-proxy` | `docker` in the global options, see [Traefik](traefik.md) |
| plugin `caddy-dns/cloudflare` | `tls { dns cloudflare {$CF_TOKEN} }`, built in |
| plugins `caddy-dns/route53`, `hetzner`, `netcup`, `duckdns` | `sudo nginr add route53`, then `tls { dns route53 {$AWS_ID} {$AWS_SECRET} }` |
| plugin `caddy-security`, for login with OpenID Connect | `sudo nginr add oidc`, then `plugin oidc <issuer> <client id> <secret> { allow *@example.com }` |
| plugin `caddy-plausible-analytics` | `sudo nginr add plausible`, then `plugin plausible https://plausible.io example.com` |
| `map {host} {app} { … }` | the same |
| plugin `replace-response` | `replace old new`, built in |
| plugin `caddy-dynamicdns` | `dynamic_dns cloudflare {$CF_TOKEN} { domains home.example.com }` in the global options |
| plugin `caddy-cloudflare-ip` | `sudo nginr add cloudflare-ips`, then `trusted_proxies cloudflare-ips` |
| plugin `caddy-crowdsec-bouncer` | `crowdsec` in the global options, built in |
| plugin `caddy-maxmind-geolocation` | `geoip` in the global options and `deny country RU` or `@m country ID`, built in, countries only |
| plugin `caddy-geo-ip` | the same, `{geoip.country_code}` works and is empty instead of `--` |

There is no `xcaddy`. The parts above are in the binary, or an experimental [plugin](../plugins.md) that `nginr add` installs without a new build.

## Things that need a change

| Caddyfile | Nginrfile |
|---|---|
| HTTP/3 is on by itself | turn it on with `servers { protocols h1 h2 h3 }` |
| `php_fastcgi` with `split`, `try_files` or `capture_stderr` | drop them, the rest works |
| `reverse_proxy … { transport fastcgi }` | `php_fastcgi` |
| `lb_policy cookie <name>` sets a cookie | `lb_policy sticky <name>`. With `cookie <name>` nginr follows a cookie of your app |
| several apps without `lb_policy` are picked at random | they take turns. `lb_policy random` does it as before |
| `client_auth` with `mode request` or `require` | only `require_and_verify` and `verify_if_given`, the others let any certificate in |
| `@m expression …` | the matching named matchers: `path`, `method`, `header`, `query`, `not` |
| `servers { client_ip_headers … }` | `X-Forwarded-For` is always the one that is read |
| `log { output file x }` rolls at 100 MiB by itself | add `roll_size 100MiB`, old files are `x.1`, `x.2` and so on, not compressed |

## Certificates

nginr gets its own certificates the first time it starts. To keep the ones Caddy has, for instance because you move many sites at once, point to them.

```nginr
example.com {
	tls /var/lib/caddy/cert/example.com.crt /var/lib/caddy/cert/example.com.key
	reverse_proxy localhost:3000
}
```

## On demand TLS

<sup>experimental</sup>

```nginr
{
	on_demand_tls {
		ask http://localhost:5555/check
	}
}

https:// {
	tls {
		on_demand
	}
	reverse_proxy localhost:3000
}
```

It is the same as in Caddy, except that nginr does not start without `ask`. `interval`, `burst` and `permission` are not there. `acme_eab` with `key_id` and `mac_key` is a global option too.

## A wildcard

```nginr
*.example.com {
	tls {
		dns cloudflare {$CF_TOKEN}
	}

	@app host app.example.com
	handle @app {
		reverse_proxy localhost:3000
	}
	handle {
		respond "Nothing here" 404
	}
}
```

For another DNS provider, `dns httpreq https://my-service` calls a service of your own with the record to set. The protocol is the one that lego calls `httpreq`.

## What nginr can not do (yet)

- The JSON config and its API. `POST /load` takes an Nginrfile
- `templates`, `handle_response`, `invoke`. `intercept` is there, but is [written in its own way](https://svviitzerland.github.io/nginr/docs/)
- `dynamic srv`. For names with many addresses there is [`resolve`](../platforms/README.md#a-name-for-all-copies)
- Plugins that bring a server of their own, like `webdav`
- DNS providers other than Cloudflare, Route 53, Hetzner, netcup, DuckDNS and `httpreq`

[← All guides](../README.md)
