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
| `nginr health` | Check that a server is up, for containers |
| `nginr adapt` | Convert an nginx config |
| `nginr hash-password` | Make a bcrypt hash for basic auth |
| `nginr ai-key <name>` | Make a key for an app that uses [`ai`](ai.md) |
| `nginr trust` | Trust the local CA |
| `nginr file-server` | Serve a folder without a config |
| `nginr reverse-proxy` | Put an app behind HTTPS without a config |
| `nginr add`, `remove`, `plugins` | Install and list [plugins](plugins.md) |
