# Documentation

New here? [Install nginr](install.md), then follow the [quick start](../README.md#quick-start).

These guides explain one topic each. Every directive and option is in the [reference](https://svviitzerland.github.io/nginr/docs/) on the website.

## Start

| Guide | What you learn |
|---|---|
| [Install](install.md) | Script, Docker, Kubernetes, systemd and by hand |
| [Commands](commands.md) | Every command on one page |
| [Features](features.md) | Everything that is built in |

## Web

| Guide | What you learn |
|---|---|
| [Load balancing](load-balancing.md) | Share visitors between copies of an app |
| [Security](security.md) | What is protected from the start, and the firewall |
| [Tunnel](tunnel.md) <sup>experimental</sup> | Put an app online that is behind a router |
| [Mail proxy](mail.md) <sup>experimental</sup> | One address in front of your mail servers |
| [Functions](functions.md) <sup>experimental</sup> | Code that only runs while somebody visits, with fire |
| [Notifications](notify.md) <sup>experimental</sup> | Get a message when an app is down |

## AI

| Guide | What you learn |
|---|---|
| [AI gateway](ai.md) | One address for Claude, GPT, Ollama and others |
| [Egress proxy](egress.md) <sup>experimental</sup> | Limit where an AI agent can connect to |

## Platforms

| Guide | What you learn |
|---|---|
| [Overview](platforms/README.md) | How nginr finds your apps, and all options |
| [Docker and Compose](platforms/docker.md) | Labels on containers |
| [Kubernetes](platforms/kubernetes.md) <sup>experimental</sup> | Helm chart, Ingress and Gateway API |
| [Docker Swarm](platforms/swarm.md) <sup>experimental</sup> | Labels on services |
| [Nomad](platforms/nomad.md) <sup>experimental</sup> | Tags on services |

## Move to nginr

| Guide | What you learn |
|---|---|
| [Overview](migrate/README.md) | How to switch without downtime |
| From another server | [nginx](migrate/nginx.md) · [Caddy](migrate/caddy.md) · [Traefik](migrate/traefik.md) · [Nginx Proxy Manager](migrate/nginx-proxy-manager.md) · [Apache](migrate/apache.md) · [HAProxy](migrate/haproxy.md) |

## More

| Guide | What you learn |
|---|---|
| [Web interface](ui.md) | Manage nginr in your browser |
| [Plugins](plugins.md) <sup>experimental</sup> | Login with Google, more DNS providers and address lists |
| [Benchmarks](benchmarks.md) | Speed and memory next to other servers |
| [Comparison](comparison.md) | What nginr has that others do not, and when to pick another one |

Something missing or wrong? [Open an issue](https://github.com/svviitzerland/nginr/issues).
