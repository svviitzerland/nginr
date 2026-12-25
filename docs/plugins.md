# Plugins (experimental)

> Plugins are new. The commands and the interface below may still change, and a plugin may have to be installed again after an update of nginr. [Tell us](https://github.com/svviitzerland/nginr/issues) how it works for you.

nginr has most things built in. What only some people need, like a login with Google or the API of a DNS provider, comes as a plugin.

```sh
sudo nginr add oidc         # install or update
nginr plugins               # what there is and what you have
sudo nginr remove oidc
```

With `sudo` a plugin is there for the whole machine, in `/usr/local/lib/nginr/plugins`, where the server itself can not change it. Without, it is there for your user only. In a container it goes into the data volume.

```sh
docker run --rm -v nginr_data:/data ghcr.io/svviitzerland/nginr add oidc
```

The plugins and the list of them are in [nginr-plugins](https://github.com/svviitzerland/nginr-plugins).

## Login with Google, Keycloak, Authentik and others

```
app.example.com {
	plugin oidc https://accounts.google.com {$ID} {$SECRET} {
		allow *@example.com me@gmail.com
	}
	reverse_proxy localhost:3000
}
```

Register `https://app.example.com/.auth/callback` as the redirect address at your provider. Only who is in `allow` gets in. `allow *` is everyone who has an account there, which for Google is the whole world.

The app gets the address in the header `X-Auth-Email`. What a client sends under that name is removed. A login lasts 24 hours, `hours 8` changes that. `/.auth/logout` ends it in that browser. Somebody you take off the list is out at once.

`plugin /admin/* oidc …` protects a part of a site. Do not trust `X-Auth-Email` in the other parts, there a client can send it. Put the plugin into the site and not into a `handle` for some paths, or the way back from the login is missing.

## Certificates and names through DNS

A certificate for `*.example.com` needs a DNS record as proof. Cloudflare is built in, others are plugins.

```
*.example.com {
	tls {
		dns hetzner {$HETZNER_TOKEN}
	}
	reverse_proxy localhost:3000
}
```

For a server at home whose address changes, `dynamic_dns` in the global options points names at it. It works with Cloudflare and the same plugins.

```
{
	dynamic_dns duckdns {$DUCKDNS_TOKEN} {
		domains me.duckdns.org
	}
}
```

nginr looks every five minutes, `every 10m` changes that. It asks icanhazip.com, or ipify.org if that is down, and `ask https://…` names another service. `ipv6` sets the IPv6 address as well.

## Lists of addresses

The name of a list goes where an address can be, in `trusted_proxies`, `allow`, `deny` and others.

```
{
	trusted_proxies cloudflare-ips
}

example.com {
	deny spamhaus-drop
	reverse_proxy localhost:3000
}
```

nginr fetches a list twice a day and keeps the last one if that fails. On the very first start a list is empty for a few seconds. Networks wider than a /8, or a /16 with IPv6, are taken for a mistake and the list is not used.

## What a plugin can do

It can compute, and ask nginr for HTTPS requests to the hosts it names. `nginr add` shows them. It has no files, no environment, no clock and no other network. A call gets 32 MB of memory, 40 requests and two minutes.

It does get what you write after its name in the config, so it can do what that API token can do. One that looks at requests also sees their headers, with the cookies, but not the body.

If a plugin that looks at requests fails, nobody gets through and the client gets a 502. If another one fails, nginr tries again later and everything else goes on.

A plugin that looks at requests takes part of a millisecond for each. Sites without one are as fast as before.

## Write one

With Rust, use the [sdk](https://github.com/svviitzerland/nginr-plugins). This is what is below it, for other languages.

A plugin is a WebAssembly module with a custom section named `nginr` that describes it.

```json
{
  "api": 1,
  "name": "hetzner",
  "version": "0.2.0",
  "about": "DNS records at Hetzner",
  "hosts": ["api.hetzner.cloud"],
  "args": ["api token"],
  "wait": 30
}
```

| Field | Meaning |
|---|---|
| `hosts` | All it can reach. `{issuer}` is the host in the argument named `issuer` |
| `args` | What a user writes after the name |
| `options` | What a user may write in the braces of `plugin` |
| `paths` | Paths of its own, such as `/.auth/*`. It gets them even if a matcher sends it only others |
| `wait` | How many seconds a new record takes to reach every name server |

It exports its `memory`, `alloc(len: i32) -> i32` which returns room for `len` bytes, and at least one of these. If it has `free(ptr: i32, len: i32)`, nginr gives each answer back through it.

| Function | Gets | Returns in `ok` |
|---|---|---|
| `present` | `name`, `value`, `args`, `now` | Anything. Adds a TXT record |
| `cleanup` | the same and `state`, what `present` returned | Nothing. Removes it |
| `address` | `name`, `type` (`A` or `AAAA`), `ip`, `args`, `now` | Nothing. Points the name there |
| `addresses` | `now` | A list of networks |
| `request` | `method`, `scheme`, `host`, `path`, `query`, `client`, `headers`, `args`, `options`, `now`, `random` | `{"set": {…}, "remove": […]}` to change headers and go on, or `{"status", "headers", "body"}` as the answer |
| `check` | `args`, `options` | Nothing. Looks at the config when it is loaded, for a plugin with `request` |

All of them have the form `(ptr: i32, len: i32) -> i64`, get JSON and return JSON. An `i64` is the address in the upper 32 bits and the length in the lower ones. The answer is `{"ok": …}` or `{"err": "what went wrong"}`.

A plugin with `request` stays in memory between requests, in more than one copy. The others start fresh each time.

The one import is `nginr.fetch(ptr: i32, len: i32) -> i64`. It takes `{"method", "url", "headers", "body"}` and answers `{"status", "body"}` or `{"err"}`, in memory from `alloc`. Redirects are not followed.

To try it, run `nginr add ./my.wasm`. The option `api http://localhost:8080` in the braces sends its requests to a server of yours instead. With a build of nginr from source, one test does a whole round with a DNS plugin.

```sh
PLUGIN=my.wasm ARGS=token NAME=_acme-challenge.example.com cargo test --test plugins a_real -- --ignored
```
