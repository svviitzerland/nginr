# Sites from container labels

Add `docker` to the global options and label your containers. nginr adds the route and the certificate, and removes them when the container stops.

```yaml
services:
  app:
    image: my/app
    labels:
      nginr: app.example.com
      nginr.port: 3000
```

Containers without the label stay private. The [compose file for labels](../docker/compose.labels.yaml) has the whole setup, with read only access to Docker. The [Traefik guide](migrate/traefik.md) explains every label.

## Labels

| Label | Meaning |
|---|---|
| `nginr` | Host names, separated by commas |
| `nginr.port` | Port in the container. The lowest one it exposes if not set |
| `nginr.path` | Only this path and what is below it |
| `nginr.strip_path` | `true` removes that path from the request |
| `nginr.import` | Snippets of the Nginrfile to use |
| `nginr.network` | Network to reach it on |

More in the [docs](https://svviitzerland.github.io/nginr/docs/#containers).
