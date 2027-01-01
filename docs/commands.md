# Commands

All commands on one page. `nginr help <command>` shows the options of each.

## Sites

These change the nginr that is running. They work at once and last after a restart.

| Command | What it does |
|---|---|
| `nginr site add <address> <app or folder>`, `remove`, `list` | Sites without the Nginrfile |
| `nginr tunnel add <address>`, `remove` <sup>experimental</sup> | On the server, add a [tunnel](tunnel.md), also with ports such as `tcp/:2222` |
| `nginr tunnel <server> --to <app>` <sup>experimental</sup> | Connect an app to that server |
| `nginr ai add`, `open`, `model`, `key`, `remove`, `list` | Providers, models and keys of [`ai`](ai.md) |
| `nginr notify add`, `test`, `remove`, `list` <sup>experimental</sup> | Who gets a [message](notify.md) when something is down |
| `nginr ui open`, `password`, `remove`, `list` | Address and users of the [web interface](ui.md) |
| `nginr ui password <name> --no-app` <sup>experimental</sup> | Take the authenticator app of a user away, for a lost phone |

`nginr site add mail/mail.example.com 10.0.0.5` puts a [mail proxy](mail.md) in front of a mail server.

`nginr site add` takes `--path /api <app>`, `--balance`, `--health`, `--spa`, `--php`, `--redirect`, `--login <user>`, `--allow`, `--rate` and `--waf`. Run it again with the same address to change a site. Name all options again, one that is left out is off. If the Nginrfile has the same address, the Nginrfile counts.

## Without a config

These need no file and no running nginr, and stop with Ctrl C.

| Command | What it does |
|---|---|
| `nginr reverse-proxy --from app.example.com --to localhost:3000` | Put an app behind HTTPS. Without `--from` it is on port 8080 |
| `nginr file-server --root . --browse` | Show a folder on port 8080, or another one with `--listen` |

## Server

| Command | What it does |
|---|---|
| `nginr run` | Run the server |
| `nginr reload` | Load a new config with zero downtime |
| `nginr upgrade` | Swap the binary with zero downtime |
| `nginr stop` | Stop gracefully |
| `nginr health` | Check that a server is up, for containers. With `--ready` also that it has read the Kubernetes cluster |
| `nginr agent` <sup>experimental</sup> | Tell nginr how busy a machine is, for [`lb_policy smart`](load-balancing.md#cpu-and-memory) |
| `nginr version` | Print the version |

## Nginrfile

| Command | What it does |
|---|---|
| `nginr validate` | Check a config for errors |
| `nginr doctor` | Check upstreams, DNS, certificates and directories too |
| `nginr fmt` | Format a config |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr sign <url> --for 24h` <sup>experimental</sup> | Make a link for [`secure_link`](https://svviitzerland.github.io/nginr/docs/#secure-links) that works for a day. The secret comes from `NGINR_LINK_SECRET` |
| `nginr trust` | Trust the local CA |

## Plugins

| Command | What it does |
|---|---|
| `nginr add`, `remove`, `plugins` <sup>experimental</sup> | Install, remove and list [plugins](plugins.md) |

[← All guides](README.md)
