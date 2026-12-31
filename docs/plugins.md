# Plugins

Most things are built into nginr. What only some people need, like a login with Google or the API of a DNS provider, comes as a plugin.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

```sh
sudo nginr add oidc         # install or update
nginr plugins               # what there is and what you have
sudo nginr remove oidc
```

After an update of nginr you may have to install a plugin again.

With `sudo` a plugin is there for the whole machine, in `/usr/local/lib/nginr/plugins`, where the server itself can not change it. Without, it is there for your user only. In a container it goes into the data volume.

```sh
docker run --rm -v nginr_data:/data ghcr.io/svviitzerland/nginr add oidc
```

The plugins and the list of them are in [nginr-plugins](https://github.com/svviitzerland/nginr-plugins).

## Login

With Google, Keycloak, Authentik and others that support OpenID Connect.

```nginr part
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

## Statistics

Counts visitors with [Plausible](https://plausible.io), in their cloud or on your own server, without a script in your pages.

```nginr part
example.com {
	plugin plausible https://plausible.io example.com
	reverse_proxy localhost:3000
}
```

Visitors do not wait for it, and if Plausible is down the site goes on. Their address and browser go to Plausible, which needs them to count.

## DNS providers

A certificate for `*.example.com` needs a DNS record as proof. Cloudflare is built in, others are plugins.

```nginr part
*.example.com {
	tls {
		dns hetzner {$HETZNER_TOKEN}
	}
	reverse_proxy localhost:3000
}
```

For a server at home whose address changes, `dynamic_dns` in the global options points names at it. It works with Cloudflare and the same plugins.

```nginr part
{
	dynamic_dns duckdns {$DUCKDNS_TOKEN} {
		domains me.duckdns.org
	}
}
```

nginr looks every five minutes, `every 10m` changes that. It asks icanhazip.com, or ipify.org if that is down, and `ask https://…` names another service. `ipv6` sets the IPv6 address as well.

## Address lists

The name of a list goes where an address can be, in `trusted_proxies`, `allow`, `deny` and others.

```nginr part
{
	trusted_proxies cloudflare-ips
}

example.com {
	deny spamhaus-drop
	reverse_proxy localhost:3000
}
```

nginr fetches a list twice a day and keeps the last one if that fails. On the very first start a list is empty for a few seconds. Networks wider than a /8, or a /16 with IPv6, are taken for a mistake and the list is not used.

## Web interface

`ui` is a plugin that has only pages for a browser. nginr runs nothing of it. See [web interface](ui.md).

## Write your own

With Rust it takes one or two functions, see [nginr-plugins](https://github.com/svviitzerland/nginr-plugins#write-your-own). [The interface](https://github.com/svviitzerland/nginr-plugins/blob/main/INTERFACE.md) is there too, for other languages.

## Security

A plugin can compute, and ask nginr for HTTPS requests to the hosts it names. `nginr add` shows them. It has no files, no environment, no clock and no other network. A call gets 32 MB of memory, 40 requests and two minutes.

It does get what you write after its name in the config, so it can do what that API token can do. One that looks at requests also sees their headers, with the cookies, but not the body.

If a plugin that looks at requests fails, nobody gets through and the client gets a 502. If another one fails, nginr tries again later and everything else goes on.

One that only hears of requests after the answer, such as `plausible`, runs in the background. If it fails or is slow the client notices nothing, and what does not fit is left out.

A plugin that looks at requests takes part of a millisecond for each. Sites without one are as fast as before.

[← All guides](README.md)
