# From HAProxy

A frontend and its backends become one site block. There is no converter.

## Before and after

HAProxy:

```haproxy
frontend web
    bind :80
    bind :443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1
    http-request redirect scheme https unless { ssl_fc }
    option forwardfor
    acl is_api path_beg /api
    use_backend api if is_api
    default_backend app

backend app
    balance leastconn
    option httpchk GET /health
    server app1 10.0.0.1:3000 check weight 2
    server app2 10.0.0.2:3000 check

backend api
    server api1 10.0.0.3:4000 check

listen postgres
    bind :5432
    mode tcp
    server db1 10.0.0.4:5432 send-proxy-v2
```

nginr:

```nginr
example.com {
	reverse_proxy /api/* 10.0.0.3:4000

	reverse_proxy 10.0.0.1:3000 weight=2 10.0.0.2:3000 {
		lb_policy least_conn
		health_uri /health
		health_interval 5s
	}
}

tcp/:5432 {
	proxy 10.0.0.4:5432 {
		proxy_protocol v2
	}
}
```

## Side by side

| HAProxy | nginr |
|---|---|
| `balance roundrobin`, `leastconn`, `source`, `uri` | `lb_policy round_robin`, `least_conn`, `ip_hash`, `uri_hash` |
| `agent-check` | `lb_policy smart` with [`nginr agent`](../load-balancing.md#cpu-and-memory) |
| `cookie SRV insert indirect nocache` | `lb_policy sticky SRV` |
| `bind … ssl ca-file ca.pem verify required` | `tls { client_auth { trust_pool file ca.pem } }` |
| `option httpchk`, `check inter 5s` | `health_uri /health`, `health_interval 5s` |
| `retries 3`, `option redispatch` | `lb_retries 3` |
| `server … maxconn 100` | `max_conns=100` after the address |
| `maxconn 20000` | `max_connections 20000` in the global options |
| `timeout connect 5s` | `dial_timeout 5s` in `transport http` |
| `timeout server 60s` | `response_header_timeout 60s` in `transport http` |
| `timeout client 30s` | `servers { timeouts { read_header 30s } }` in the global options |
| `bind … accept-proxy` | `proxy_protocol 10.0.0.0/8` in the global options |
| `server … send-proxy-v2` | `proxy_protocol v2`, for `tcp/` sites |
| `http-request deny if { src -f blocked.txt }` | `deny file /etc/nginr/blocked.txt` |
| stick table with `http_req_rate` | `rate_limit 100r/s` |
| stick table that counts errors | `ban 10 in 1m for 1h` |
| `http-response set-header X-A b` | `header X-A b` |
| `http-request auth` | `basic_auth` |
| `cache` | `cache { ttl 10m }` |
| `stats enable` | `status` |
| `haproxy -c -f` | `nginr validate` |

`accept-proxy` works per address and not per port in nginr. A listed balancer has to send the header on every connection, and for everybody else it is never read.

## What nginr can not do (yet)

- Change weights or drain a server at run time. Edit the file and run `nginr reload`, connections stay open
- ACLs over response data, maps, Lua, SPOE
- Health checks for databases
- Agents that say `down` or `drain`. `nginr agent` tells CPU and memory only
- Routing QUIC by host name
- Sharing its state between two servers

[← All guides](../README.md)
