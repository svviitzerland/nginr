# Kubernetes

The [page on the website](https://svviitzerland.github.io/nginr/docs/kubernetes/) has recipes to copy and checks an Ingress you paste.

nginr serves Ingresses, the Gateway API and plain Services from one small program. This is experimental, so how you set it up may still change.

```sh
helm install nginr oci://ghcr.io/svviitzerland/charts/nginr -n nginr --create-namespace \
  --set-string config.global="email you@example.com"
```

## Put an app online

One annotation on the Service is all it takes. No Ingress, no cert-manager.

```sh
kubectl annotate service my-app nginr/host=app.example.com
```

nginr gets the certificate, sends plain HTTP to HTTPS and follows the pods as they come and go.

| Annotation | Meaning |
|---|---|
| `nginr/host` | Host names, separated by commas |
| `nginr/port` | Port of the Service. The first one if not set |
| `nginr/path` | Only this path and what is below it |
| `nginr/tls-secret` | A certificate from a Secret |
| `nginr/tls` | `off` for plain HTTP only |

Do you not want that everybody who can change a Service can put it online? Set `serviceAnnotations: false`.

## Ingress

Use `ingressClassName: nginr`. A host under `tls` with a `secretName` uses that Secret, for example from cert-manager. Without a `secretName` nginr gets the certificate itself.

These work on an Ingress and on a Service:

| Annotation | Meaning |
|---|---|
| `nginr/waf` | `on`, or `detect` to only log |
| `nginr/cache` | How long answers are kept, such as `10m` |
| `nginr/strip-path` | `true` removes the path from the request |
| `nginr/import` | Snippets from `config.sites` of the chart, for everything else nginr can do |

## Coming from ingress-nginx

ingress-nginx is retired. nginr reads its annotations, so your Ingresses can stay as they are.

1. Install nginr beside it with `--set "ingressClass.names={nginr,nginx}"`. Both serve the same Ingresses now
2. Try your sites against the address of nginr with `curl --resolve app.example.com:443:<address>`
3. Look for `kubernetes:` in the logs of nginr. It says which annotation it can not do
4. Point your DNS at nginr, wait, and remove ingress-nginx

| Works | |
|---|---|
| Paths | `rewrite-target`, `use-regex`, `app-root`, `x-forwarded-prefix`, `server-alias` |
| Redirects | `ssl-redirect`, `force-ssl-redirect`, `permanent-redirect`, `temporal-redirect`, `from-to-www-redirect` |
| Access | `whitelist-source-range`, `denylist-source-range`, `limit-rps`, `limit-rpm`, `enable-cors` and its options |
| Login | `auth-type: basic`, `auth-url`, `auth-signin`, `auth-response-headers`, `auth-tls-secret` |
| Apps | `backend-protocol`, `proxy-ssl-*`, `proxy-body-size`, the timeouts, `upstream-vhost`, `service-upstream` |
| Balancing | `affinity: cookie`, `upstream-hash-by`, `load-balance`, `canary` by header, cookie and weight |

What would leave a path less protected than before is not skipped in silence. A path with `configuration-snippet`, `server-snippet`, `auth-snippet`, `ssl-passthrough`, `limit-connections` or `auth-tls-match-cn` answers 503 until you change it, and the log says why. Put the rest of a snippet into `config.sites` and use `nginr/import`. If you know that you do not need one, name it in `nginr/ignore`.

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

nginr is run against the official conformance tests of the Gateway API. What is left are the points below and names that two Gateways serve at once.

All Gateways share the address of nginr, so you pay for one load balancer. The oldest Gateway that serves a host name keeps it. A route of another namespace can not take it over.

A CORS filter that allows every origin with `*` never allows credentials, whatever `allowCredentials` says.

Not there (yet) are RequestMirror, BackendTLSPolicy, ListenerSet, filters for a single backend and TLSRoute that ends TLS.

## Several replicas

The chart starts two. They share certificates through Secrets in the namespace of nginr: one replica orders and all of them can answer the CA. What nginr signs itself, for `tls internal` and the egress proxy, is the same on all of them. No shared disk and no database.

A new pod counts as ready once it has read the cluster, so an update does not answer 404 on the way. `nginr health --ready` asks for that.

## Limits

* Limits per client, bans and the cache are counted in each replica
* nginr reads the Secrets of the namespaces it serves. Set `namespaces` to those it should see

All values are in [values.yaml](../charts/nginr/values.yaml). For the way out of the cluster there is the [egress proxy](egress.md).
