# Docker and Compose

Put one label on your container. nginr finds it, gets the certificate, and removes the site when the container is gone. It works with Podman as well, with the path of its socket in the compose file.

## Set it up

1. Take the [compose file](../../docker/compose.labels.yaml). It starts nginr and makes the network `apps`
2. Put an Nginrfile into the folder `config` next to it

   ```nginr
   {
   	email you@example.com
   	docker tcp://docker:2375
   }
   ```

3. Start it with `docker compose -f compose.labels.yaml up -d`

## Put an app online

```yaml
services:
  app:
    image: my/app
    networks: [apps]
    labels:
      nginr: app.example.com
      nginr.port: 3000
networks:
  apps: { external: true }
```

Without Compose it is the same:

```sh
docker run -d --network apps --label nginr=app.example.com --label nginr.port=3000 my/app
```

[All options](README.md#options) work as labels. [Popular apps](README.md#popular-apps) says what Nextcloud, Home Assistant and others need.

## Several copies

`docker compose up --scale app=3` is enough. nginr shares the visitors between all copies, and [`nginr.load-balance`](../load-balancing.md) says how. A copy that is gone gets no more visitors at once.

## Networks and the Docker socket

nginr has to share a network with the app, or the app publishes its port. With several networks `nginr.network` says which one to use.

Whoever can write to the Docker socket controls the machine, so in the compose file a small proxy that only allows reading stands in between. If nginr runs on the machine itself, write `docker` without an address.

## Health checks

A copy whose health check fails, or is not done (yet), only gets visitors if there is no healthy one. So a slow or wrong health check does not take your site away.

## Coming from Traefik

Paste your labels on the [website](https://svviitzerland.github.io/nginr/platforms/#from), and see the [guide](../migrate/traefik.md).

## Limits

- Run one nginr. Several share their certificates only in Kubernetes (yet)

[← All guides](../README.md)
