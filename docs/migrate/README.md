# Moving to nginr

Pick what you run today.

| From | Effort | How |
|---|---|---|
| [nginx](nginx.md) | Minutes | `nginr adapt` converts the config |
| [Caddy](caddy.md) | Minutes | Your `Caddyfile` mostly runs as it is |
| [Traefik](traefik.md) | An hour | Container labels stay, with fewer of them |
| [ingress-nginx](../platforms/kubernetes.md#coming-from-ingress-nginx) | An hour | Most Ingresses stay as they are, some snippets have to change |
| [Nginx Proxy Manager](nginx-proxy-manager.md) | An hour | One short block per proxy host |
| [Apache](apache.md) | Depends on `.htaccess` | One block per virtual host |
| [HAProxy](haproxy.md) | Depends on your ACLs | One block per frontend |

Each guide has the same three parts: how to switch, a table with the old and the new way side by side, and a list of what nginr can not do yet. Read that last part first. nginr is young and that list gets shorter with every release. If something you need is on it, [tell us](https://github.com/svviitzerland/nginr/issues), because that decides what comes next.

## Switching without downtime

This works from every server.

1. Write the `Nginrfile` and check it. `nginr validate` names the file and line of a mistake.
2. Run nginr next to the old server on other ports.

   ```nginr
   {
   	http_port 8080
   	https_port 8443
   	auto_https off
   	admin localhost:2020
   }

   http://example.com {
   	reverse_proxy localhost:3000
   }
   ```

3. Ask it for your real sites and compare the answers.

   ```sh
   curl -H 'Host: example.com' http://localhost:8080/
   ```

4. Remove the test options, stop the old server and start nginr. To go back, stop nginr and start the old one.

Let's Encrypt limits how many certificates you can get for the same name in a week. While you are trying things out, use `acme_staging` in the global options, or point `tls` to the certificates you already have.

```nginr
example.com {
	tls /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem
	reverse_proxy localhost:3000
}
```

Delete the `tls` line later and nginr looks after the certificate itself.

Something missing or wrong in a guide? [Open an issue](https://github.com/svviitzerland/nginr/issues).
