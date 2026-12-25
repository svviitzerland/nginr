# Plugins (experimental)

> Plugins are new. The commands and the interface below may still change, and a plugin may have to be installed again after an update of nginr. [Tell us](https://github.com/svviitzerland/nginr/issues) how it works for you.

nginr has most things built in. What only some people need, like the API of a DNS provider, comes as a plugin.

```sh
sudo nginr add hetzner      # install or update
nginr plugins               # what there is and what you have
sudo nginr remove hetzner
```

With `sudo` a plugin is there for the whole machine, in `/usr/local/lib/nginr/plugins`, where the server itself can not change it. Without, it is there for your user only. In a container it goes into the data volume.

```sh
docker run --rm -v nginr_data:/data ghcr.io/svviitzerland/nginr add hetzner
```

The plugins and the list of them are in [nginr-plugins](https://github.com/svviitzerland/nginr-plugins).

## What a plugin can do

It can compute, and ask nginr for HTTPS requests to the hosts it names. `nginr add` shows them. It has no files, no environment, no clock and no other network. A call gets 32 MB of memory, 40 requests and two minutes. If it crashes, that certificate is tried again later and everything else goes on.

It does get what you write after its name in the config, so it can do what that API token can do.

## Write one

With Rust, use the [sdk](https://github.com/svviitzerland/nginr-plugins). This is what is below it, for other languages.

A plugin is a WebAssembly module with a custom section named `nginr` that describes it.

```json
{
  "api": 1,
  "name": "hetzner",
  "version": "0.1.0",
  "about": "DNS records at Hetzner",
  "hosts": ["api.hetzner.cloud"],
  "args": ["api token"],
  "wait": 30
}
```

`args` is what a user writes after the name. `wait` is how many seconds a new record takes to reach every name server.

It exports its `memory` and three functions.

| Function | Does |
|---|---|
| `alloc(len: i32) -> i32` | Returns room for `len` bytes |
| `present(ptr: i32, len: i32) -> i64` | Adds the TXT record |
| `cleanup(ptr: i32, len: i32) -> i64` | Removes it |

Both get JSON and return JSON. An `i64` is the address in the upper 32 bits and the length in the lower ones.

```json
{"name": "_acme-challenge.example.com", "value": "abc", "args": ["token"], "now": 1766620800, "state": null}
```

The answer is `{"ok": …}` or `{"err": "what went wrong"}`. `cleanup` gets back as `state` what `present` returned in `ok`.

The one import is `nginr.fetch(ptr: i32, len: i32) -> i64`. It takes `{"method", "url", "headers", "body"}` and answers `{"status", "body"}` or `{"err"}`, in memory from `alloc`. Redirects are not followed.

To try it, run `nginr add ./my.wasm`. The option `api http://localhost:8080` next to `wait` sends its requests to a server of yours instead. With a build of nginr from source, one test does a whole round.

```sh
PLUGIN=my.wasm ARGS=token NAME=_acme-challenge.example.com cargo test --test plugins a_real -- --ignored
```
