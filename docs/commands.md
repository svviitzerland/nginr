# Commands

`nginr help <command>` shows the options of each.

| Command | What it does |
|---|---|
| `nginr run` | Run the server |
| `nginr validate` | Check a config for errors |
| `nginr doctor` | Check upstreams, DNS, certificates and directories too |
| `nginr fmt` | Format a config |
| `nginr reload` | Load a new config with zero downtime |
| `nginr upgrade` | Swap the binary with zero downtime |
| `nginr stop` | Stop gracefully |
| `nginr health` | Check that a server is up, for containers. With `--ready` also that it has read the Kubernetes cluster |
| `nginr agent` | Tell nginr how busy a machine is, for [`lb_policy smart`](load-balancing.md#cpu-and-memory-experimental) |
| `nginr tunnel add <address>`, `remove` | On the server, make a key for [an app at home](tunnel.md) (experimental) |
| `nginr tunnel <server>` | Make [an app at home](tunnel.md) reachable through nginr on a server (experimental) |
| `nginr notify` | Send a test [message](notify.md) (experimental) |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr site add <address> <app or folder>`, `remove`, `list` | Sites without the Nginrfile, live at once. |
| `nginr ui password [user]`, `list`, `remove` | Users of the [web interface](ui.md), `--look` for one who changes nothing |
| `nginr ai open`, `add`, `remove`, `model`, `key`, `list` | Providers, models and keys of [`ai`](ai.md), while nginr runs |
| `nginr trust` | Trust the local CA |
| `nginr file-server` | Serve a folder without a config |
| `nginr reverse-proxy` | Put an app behind HTTPS without a config |
| `nginr add`, `remove`, `plugins` | Install and list [plugins](plugins.md) |
