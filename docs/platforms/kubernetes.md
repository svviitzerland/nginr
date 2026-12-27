# Kubernetes

Install nginr once, then one line puts an app online. You need no Ingress and no cert-manager.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

```sh
helm install nginr oci://ghcr.io/svviitzerland/charts/nginr -n nginr --create-namespace \
  --set-string config.global="email you@example.com"
```

## Put an app online

```sh
kubectl annotate service my-app nginr/host=app.example.com
```

[All options](README.md#options) work as annotations, such as `nginr/limit-rps`. `host`, `port`, `path` and `tls` are for a Service. An Ingress or a route says these itself. `nginr/tls-secret` uses a certificate from a Secret.

With this, everybody who can change a Service can put it online. Set `serviceAnnotations: false` if you do not want that.

## Ingress

New Ingresses use `ingressClassName: nginr`. A host under `tls` with a `secretName` uses that Secret. Without one nginr gets the certificate itself. An Ingress with `force-ssl-redirect` and no `tls` gets a certificate that nginr signs itself, and browsers warn about it. Add `tls` for a real one.

## Gateway API

Install the Gateway API and set `gatewayApi.createClass: true`. HTTPRoute, GRPCRoute, TLSRoute, TCPRoute and UDPRoute work, with ReferenceGrant and the status on every object.

A listener can leave its certificates to nginr. Each host name of a route gets one, so you do not need a listener per name:

```yaml
listeners:
  - name: https
    port: 443
    protocol: HTTPS
    tls:
      options:
        svviitzerland.github.io/certificate: auto
```

Ports of listeners open by themselves on the Service of nginr and close again when the Gateway is gone. Set `gatewayApi.openPorts: false` if you want to do that yourself. TLSRoute and HTTPS can share port 443, as long as their names differ.

All Gateways share the address of nginr, so you pay for one load balancer. The oldest Gateway that serves a host name keeps it. A route of another namespace can not take it over.

### What is supported

nginr is run against the official conformance tests of the Gateway API. What is left are the points below and names that two Gateways serve at once.

A CORS filter that allows every origin with `*` never allows credentials, whatever `allowCredentials` says.

Copies of requests, ListenerSet, BackendTLSPolicy, client certificates, filters for a single backend and TLSRoute that ends TLS work too. A TLSRoute that ends TLS can not ask its app over TLS (yet). If a BackendTLSPolicy wants that, the connection is closed and nothing goes out in the clear. An external login works over HTTP and not over gRPC. The options of nginr go on an HTTPRoute or a GRPCRoute as well, but not those for what the route says itself, such as `strip-path`, `canary` and `backend-protocol`.

Not there (yet) is ExtensionRef. A route that uses it is refused.

## Several replicas

The chart starts two. They share certificates through Secrets in the namespace of nginr: one replica orders and all of them can answer the CA. What nginr signs itself, for `tls internal` and the egress proxy, is the same on all of them. No shared disk and no database.

A new pod counts as ready once it has read the cluster, so an update does not answer 404 on the way. `nginr health --ready` asks for that.

nginr reads the Secrets of the namespaces it serves. Set `namespaces` to those it should see. All values are in [values.yaml](../../charts/nginr/values.yaml). For the way out of the cluster there is the [egress proxy](../egress.md).

## More than one nginr

Give each its own classes, and its own namespace to live in:

```sh
helm install nginr-b oci://ghcr.io/svviitzerland/charts/nginr -n nginr-b --create-namespace \
  --set "ingressClass.names={nginr-b}" --set serviceAnnotations=false \
  --set gatewayApi.createClass=true --set "gatewayApi.classes={nginr-b}"
```

| Value of the chart | In the `kubernetes` block | Meaning |
|---|---|---|
| `gatewayApi.classes` | `gateway_class <names>` or `off` | Only Gateways of these classes, or none. All classes of nginr if not set, so set it for each nginr |
| `publish` | `publish <addresses>` or `off` | The address that Ingresses and Gateways show. That of its own Service if not set. With `off` nginr writes none |

Every nginr serves a Service with `nginr/host`, so only one of them should have `serviceAnnotations`.

## Coming from ingress-nginx

ingress-nginx is retired. nginr reads its annotations, so your Ingresses can stay as they are.

1. Install nginr beside it with `--set "ingressClass.names={nginr,nginx}" --set "publish={off}"`. Both serve the same Ingresses now, and only ingress-nginx writes its address on them, so external-dns moves nobody
2. Try your sites against the address of nginr with `curl --resolve app.example.com:443:<address>`
3. Look for `kubernetes:` in the logs of nginr. It says which annotation it can not do
4. Point your DNS at nginr, wait, and remove ingress-nginx. If external-dns does that for you, do step 5 first
5. Run `helm upgrade` without `publish`, so that the Ingresses show the address of nginr

Nearly all annotations work, and `configuration-snippet` as long as it only sets headers. A path with `server-snippet`, `auth-snippet`, `stream-snippet` or `modsecurity-snippet` answers 503 until you change it. Put what they did into `config.sites` of the chart and use `nginr/import`. If you know that you do not need one, name it in `nginr/ignore`.

Settings for buffers, ciphers and kept connections do nothing in nginr, since there is nothing to choose. The log says so once.

## Limits

- Limits for each visitor, bans and the cache are counted in each nginr
- IngressRoute and Middleware of Traefik are not read

[← All guides](../README.md)
