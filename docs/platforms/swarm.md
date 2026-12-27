# Docker Swarm

Put one label on your service. The labels are those of [Docker](docker.md), only below `deploy`.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

1. Take the [stack file](../../docker/swarm.yaml). It starts nginr on a manager and makes the network `apps`
2. Put an Nginrfile next to it

   ```nginr
   {
   	email you@example.com
   	docker tcp://docker:2375
   }
   ```

3. Start it with `docker stack deploy -c swarm.yaml nginr`

## Put an app online

```yaml
services:
  app:
    image: my/app
    networks: [apps]
    deploy:
      replicas: 3
      labels:
        nginr: app.example.com
        nginr.port: 3000
networks:
  apps: { external: true }
```

[All options](README.md#options) work as labels. [Popular apps](README.md#popular-apps) says what Nextcloud, Home Assistant and others need.

## How visitors are shared

nginr sends visitors to the tasks themselves and not to the address of the service, so sessions, retries and health work for each of them. If nginr runs outside of Swarm it uses the published port. A new copy gets visitors about two seconds after it is ready.

## Limits

- Run nginr on a manager, since only a manager knows the services
- Run one nginr. Several share their certificates only in Kubernetes (yet)

[← All guides](../README.md)
