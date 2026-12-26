# Commands

`nginr help <command>` shows the options of each.

## Sites and what they need

These talk to the nginr that is running. What they do counts at once and is still there after a restart.

| Command | What it does |
|---|---|
| `nginr site add <address> <app or folder>`, `remove`, `list` | Sites without the Nginrfile |
| `nginr tunnel add <address>`, `remove` | On the server, make a key for [an app at home](tunnel.md) (experimental) |
| `nginr tunnel <server> --to <app>` | At home, connect [the app](tunnel.md) to that server (experimental) |
| `nginr ai add`, `open`, `model`, `key`, `remove`, `list` | Providers, models and keys of [`ai`](ai.md) |
| `nginr notify add`, `test`, `remove`, `list` | Who gets [messages](notify.md) when something is down (experimental) |
| `nginr ui open`, `password`, `remove`, `list` | Address and users of the [web interface](ui.md) |

`nginr site add` takes `--path /api <app>`, `--balance`, `--health`, `--spa`, `--php`, `--redirect`, `--login <user>`, `--allow`, `--rate` and `--waf`. Run it again with the same address to change a site. If the Nginrfile has the same address, the Nginrfile counts.

## Just for a moment

They need no file and no running nginr, and stop with Ctrl C.

| Command | What it does |
|---|---|
| `nginr reverse-proxy --from app.example.com --to localhost:3000` | Put an app behind HTTPS. Without `--from` it is on port 8080 |
| `nginr file-server --root . --browse` | Show a folder on port 8080, or another one with `--listen` |

## The server

| Command | What it does |
|---|---|
| `nginr run` | Run the server |
| `nginr reload` | Load a new config with zero downtime |
| `nginr upgrade` | Swap the binary with zero downtime |
| `nginr stop` | Stop gracefully |
| `nginr health` | Check that a server is up, for containers. With `--ready` also that it has read the Kubernetes cluster |
| `nginr agent` | Tell nginr how busy a machine is, for [`lb_policy smart`](load-balancing.md#cpu-and-memory-experimental) |
| `nginr version` | Print the version |

## The Nginrfile

| Command | What it does |
|---|---|
| `nginr validate` | Check a config for errors |
| `nginr doctor` | Check upstreams, DNS, certificates and directories too |
| `nginr fmt` | Format a config |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr trust` | Trust the local CA |

## Plugins

| Command | What it does |
|---|---|
| `nginr add`, `remove`, `plugins` | Install, remove and list [plugins](plugins.md) (experimental) |
