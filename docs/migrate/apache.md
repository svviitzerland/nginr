# From Apache

A virtual host becomes one short site block. There is no converter, and nginr does not read `.htaccess`, so look first how much your sites rely on it.

## Look for .htaccess

```sh
# what is there to move?
find /var/www -name .htaccess -not -path '*/node_modules/*' | xargs wc -l
```

## Before and after

Apache:

```apache
<VirtualHost *:80>
    ServerName example.com
    ServerAlias www.example.com
    Redirect permanent / https://example.com/
</VirtualHost>
<VirtualHost *:443>
    ServerName example.com
    ServerAlias www.example.com
    DocumentRoot /var/www/html
    SSLEngine on
    SSLCertificateFile    /etc/letsencrypt/live/example.com/fullchain.pem
    SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem
    <Directory /var/www/html>
        AllowOverride All
        Require all granted
    </Directory>
    <FilesMatch \.php$>
        SetHandler "proxy:unix:/run/php/php-fpm.sock|fcgi://localhost"
    </FilesMatch>
</VirtualHost>
```

nginr:

```nginr
example.com, www.example.com {
	root * /var/www/html
	encode
	php_fastcgi unix//run/php/php-fpm.sock
	file_server
}
```

If PHP runs inside Apache (`mod_php`), install PHP-FPM first, for example with `apt install php-fpm`. nginr has to be allowed to use its socket: add `SupplementaryGroups=www-data` to [its service](../install.md#start-with-the-machine).

## Side by side

| Apache | nginr |
|---|---|
| `ServerName`, `ServerAlias` | `example.com, www.example.com { }` |
| `DocumentRoot` | `root * /var/www/html` and `file_server` |
| `ProxyPass / http://localhost:3000/` | `reverse_proxy localhost:3000` |
| `ProxyPass /api http://localhost:4000` | `handle_path /api/* { reverse_proxy localhost:4000 }` |
| `ProxyPassReverse` | not needed when the app knows its public address |
| `BalancerMember` | `reverse_proxy a:80 b:80` |
| `Redirect permanent /old /new` | `redir /old /new permanent` |
| `RewriteRule ^old/(.*)$ /new/$1` | `@old path_regexp r ^/old/(.*)$` and `rewrite @old /new/{re.r.1}` |
| `RewriteCond %{REQUEST_FILENAME} !-f` to `index.php` | part of `php_fastcgi` |
| `RewriteCond %{REQUEST_FILENAME} !-f` to `index.html` | `try_files {path} /index.html` |
| `Header set X-Frame-Options DENY` | `header X-Frame-Options DENY` |
| `AuthType Basic`, `AuthUserFile` | `basic_auth { alice <hash> }` |
| `Require ip 10.0.0.0/8` | `allow 10.0.0.0/8` and `deny all` |
| `SSLVerifyClient require`, `SSLCACertificateFile` | `tls { client_auth { trust_pool file ca.pem } }` |
| `Options +Indexes` | `file_server browse` |
| `ErrorDocument 404 /404.html` | `handle_errors 404 { rewrite * /404.html` and `file_server }` |
| `LimitRequestBody 10485760` | `request_body { max_size 10MB }` |
| `mod_deflate`, `mod_brotli` | `encode` |
| `mod_security` | `waf`, with its own rules |
| `mod_evasive`, fail2ban | `rate_limit` and `ban` |
| `mod_status` | `status` |
| `apachectl configtest` | `nginr validate` |
| `apachectl graceful` | `nginr reload` |

Hashes made by `htpasswd` can be copied. The old kinds are easier to guess, so use `nginr hash-password` for new ones.

## WordPress

WordPress asks for `.htaccess` only for pretty links, which `php_fastcgi` does by itself. Security plugins that write rules there do not protect you any more. Block those paths yourself.

```nginr
example.com {
	root * /var/www/html
	encode
	waf
	ban 10 in 1m for 1h

	@closed path /xmlrpc.php /wp-config.php /wp-content/uploads/*.php
	respond @closed 403

	rate_limit /wp-login.php 10r/m

	php_fastcgi unix//run/php/php-fpm.sock
	file_server
}
```

## What nginr can not do (yet)

- Read `.htaccess`. For shared hosting where customers bring their own, Apache fits better today
- `mod_php`, CGI scripts, `mod_wsgi`, `mod_perl`. Run the app as its own service, with PHP-FPM, `uwsgi` or `scgi`
- LDAP, Kerberos and digest login. `forward_auth` with a login service can stand in
- WebDAV, Subversion, server side includes

[← All guides](../README.md)
