# From nginx

`nginr adapt` converts your config. This guide shows what comes out, and what is left to you.

## Convert your config

```sh
nginr adapt --nginx /etc/nginx/nginx.conf --out Nginrfile
nginr validate --config Nginrfile
```

The converter follows `include`, prints a warning for everything that needs a look and keeps what it can not convert as a `# TODO nginx:` comment.

`proxy_cache`, `internal`, `set_real_ip_from`, `map`, `sub_filter`, `secure_link` with an md5, `uwsgi_pass`, `scgi_pass`, `grpc_pass`, `mail` with `auth_http` and a `set` with one fixed value are converted, and `$request_uri` becomes `{orig_uri}`. The configs that Nextcloud, GitLab, Mastodon, Chatwoot, Overleaf, Sentry and wallabag ship leave no `# TODO`. Read the warnings even so. Nextcloud in a subfolder leaves one `rewrite` to you.

These work in nginr, but the converter leaves them to you (yet): `auth_request`, `error_page` with a named location or inside a location, `limit_conn`, `mirror`, `split_clients`, `geoip2`, `sticky`, `proxy_next_upstream` and `proxy_intercept_errors`. A location with `auth_request` is closed with `deny all` until you have written the login.

## Before and after

nginx:

```nginx
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
server {
    listen 443 ssl http2;
    server_name example.com;
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    gzip on;
    location / {
        proxy_pass http://localhost:3000;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

nginr:

```nginr
example.com {
	encode
	reverse_proxy localhost:3000
}
```

The redirect, the certificate and its renewal, HTTP/2, the forwarded headers and WebSocket are all part of the default.

## Side by side

| nginx | nginr |
|---|---|
| `server_name a.com www.a.com;` | `a.com, www.a.com { }` |
| `root /srv/www;` | `root * /srv/www` and `file_server` |
| `try_files $uri /index.html;` | `try_files {path} /index.html` |
| `proxy_pass http://unix:/run/app.sock;` | `reverse_proxy unix//run/app.sock` |
| `location /api/ { proxy_pass http://app; }` | `reverse_proxy /api/* app:80` |
| `location /api/ { proxy_pass http://app/; }` | `handle_path /api/* { reverse_proxy app:80 }` |
| `upstream app { least_conn; server a; server b; }` | `reverse_proxy a:80 b:80 { lb_policy least_conn }` |
| `return 301 https://new.com$request_uri;` | `redir https://new.com{orig_uri} permanent` |
| `rewrite ^/old/(.*)$ /new/$1;` | `@old path_regexp r ^/old/(.*)$` and `rewrite @old /new/{re.r.1}` |
| `add_header X-Frame-Options DENY;` | `header X-Frame-Options DENY` |
| `client_max_body_size 10m;` | `request_body { max_size 10MB }` |
| `limit_req_zone` and `limit_req` | `rate_limit 10r/s burst 20` |
| `limit_conn` | `limit_conn 50` |
| `split_clients` | `split { 9 { … } 1 { … } }` |
| `mirror` | `mirror app-new:8080` |
| `proxy_intercept_errors` with `error_page` | `intercept 5xx { reverse_proxy error-pages:80 }` |
| `proxy_next_upstream http_503` | `lb_retry_on 503` in `reverse_proxy` |
| `access_log off` in a location | `skip_log /health` |
| `auth_basic` | `basic_auth { alice <hash> }`, with the hash from your password file |
| `auth_request /auth;` | `forward_auth auth:4180 { uri /auth }` |
| `allow 10.0.0.0/8; deny all;` | `allow 10.0.0.0/8` and `deny all` |
| `geoip2` module and a `map` over countries | `geoip` in the global options and `deny country RU` |
| `proxy_cache` | `cache { ttl 10m }` |
| `fastcgi_pass unix:/run/php/php-fpm.sock;` | `php_fastcgi unix//run/php/php-fpm.sock` |
| `set_real_ip_from 10.0.0.0/8;` | `trusted_proxies 10.0.0.0/8` in the global options |
| `listen 443 quic;` and the `Alt-Svc` header | `servers { protocols h1 h2 h3 }` in the global options |
| `listen 443 proxy_protocol;` | `proxy_protocol 10.0.0.0/8` in the global options |
| `stream { server { listen 5432; proxy_pass db:5432; } }` | `tcp/:5432 { proxy db:5432 }` |
| `listen 53 udp` in a `stream` server | `udp/:53 { proxy dns:53 }` |
| `ssl_preread on` with a `map` of names | `sni a.com { proxy app:443 }` in a `tcp/` site |
| `ssl_client_certificate ca.pem; ssl_verify_client on;` | `tls { client_auth { trust_pool file ca.pem } }` |
| `least_time header;` | [`lb_policy smart`](../load-balancing.md) |
| `map $host $app { … }` | `map {host} {app} { … }` |
| `if ($app = x) { … }` | `@x vars {app} x` and `handle @x { … }` |
| `proxy_pass http://$app;` with a `map` | `reverse_proxy {app}` |
| `sub_filter old new;` | `replace old new` |
| `X-Accel-Redirect` with an `internal` location | `accel_redirect /protected/* /srv/files` |
| `secure_link` | `secure_link {$LINK_SECRET}`, or `secure_link { md5 "…" }` for links you have already |
| `uwsgi_pass`, `scgi_pass` | `uwsgi app:3031`, `scgi app:4000` |
| `grpc_pass grpc://app:50051;` | `reverse_proxy h2c://app:50051` |
| `sticky cookie srv;` | `lb_policy sticky srv` |
| `stub_status;` | `metrics` or `status` |
| certbot and its timer | nothing, it is built in |
| `nginx -t` | `nginr validate` |
| `nginx -s reload` | `nginr reload` |

## Files first, then the app

This is `location / { try_files $uri @app; }` in nginr:

```nginr
example.com {
	root * /srv/www
	route {
		file_server {
			pass_thru dirs
		}
		reverse_proxy app:80
	}
}
```

`dirs` sends directories to the app as well. Leave it out for `try_files $uri $uri/ @app`.

## A PHP site

```nginr
example.com {
	root * /var/www/html
	encode
	php_fastcgi unix//run/php/php-fpm.sock
	file_server
}
```

This covers WordPress, Laravel and most others. A `.php` file runs only if it exists, everything that is not a file goes to `index.php`, and names that start with a dot are never served.

## What behaves differently

- nginx answers a name it does not know with the first server of that port. nginr only answers the names in the file. Add a `:80 { }` site if you need a default
- `cache { ttl 10m }` keeps no answer to a visitor with a cookie unless the app sends a `Cache-Control` that allows it. nginx keeps it with `proxy_cache_valid`
- `allow` and `deny` in a location add to the outer ones. In nginx they replace them. The converter warns when your config depends on that
- `header` adds to the outer ones too. In nginx one `add_header` in a location drops all the outer ones
- A `map` tells capital letters apart, and `replace` changes every place and not only the first
- Files that start with a dot, like `.git` and `.env`, are not served
- `X-Forwarded-*` from a client is replaced unless the client is in `trusted_proxies`
- An upstream connection that carried an NTLM or Kerberos login is closed afterwards. NTLM needs one connection for the whole login, so it does not work through nginr

## What nginr can not do (yet)

- An `if` with more than a `return` in it, and a `set` that changes. A `map` or a matcher covers most of them
- `proxy_pass` to an address that is put together from the request. With a `map` it works
- `X-Accel-Redirect` to a location that asks another app. Files work
- Lua, njs, Perl and dynamic modules
- Server side includes, image filter, WebDAV

[← All guides](../README.md)
