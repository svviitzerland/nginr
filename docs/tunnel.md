# Tunnel to an app at home

Your app runs at home, on a machine that nobody can reach from the internet. You have a small server that everybody can reach. `nginr tunnel` connects the two, so `cloud.example.com` shows the app at home. No port of your router is opened, and it works behind a provider that gives you no address of your own.

This is experimental, so how it is set up may still change.

## Set it up

You install [nginr on both machines](install.md), and `cloud.example.com` points at the server.

1. **On the server**, where nginr is running, add the name:

   ```sh
   nginr tunnel add cloud.example.com
   ```

   It makes a key and shows the command for the other side. The key is only shown then.

2. **At home** run that command with the port of your app. There is no Nginrfile:

   ```sh
   export NGINR_TUNNEL_KEY=<the key>
   nginr tunnel cloud.example.com --to localhost:8080
   ```

It says `connected` and the site is online. `--to` can also be another machine at home, such as `192.168.1.20:8123`.

If you lost the key, run `nginr tunnel remove cloud.example.com` and add it again. The old key ends with that.

### In the Nginrfile

The same without `nginr tunnel add`, for example to add a login or limits. Make a key with `openssl rand -hex 32`, write it into the Nginrfile and run `nginr reload`:

```nginr
{
	tunnel cloud 0123456789abcdef0123456789abcdef
}

cloud.example.com {
	reverse_proxy tunnel/cloud
}
```

Use your own key. To keep it out of the file, write `{$TUNNEL_KEY}` and set it in the environment of nginr. The command at home is the same. The name of the tunnel is the first part of the address, and `--name` sets another one.

### Start it with the machine

To start it with the machine at home, put this into `/etc/systemd/system/nginr-tunnel.service` and run `sudo systemctl enable --now nginr-tunnel`:

```ini
[Service]
ExecStart=/usr/local/bin/nginr tunnel cloud.example.com --to localhost:8080
Environment=NGINR_TUNNEL_KEY=<the key>
Restart=always
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

## Several apps

Add each one with `nginr tunnel add`, which gives it a tunnel and a key of its own, and start `nginr tunnel` once for each. Or put an nginr at home too, and let the tunnel lead to that one.

All that `reverse_proxy` can do works here as well, such as limits, a login, `health_uri` or a second app to fall back to:

```
reverse_proxy tunnel/home tunnel/office {
	lb_policy first
}
```

## Good to know

* Visitors see the address of the server and never the one at home. The app finds the address of the visitor in `X-Forwarded-For`
* The way between both machines is encrypted. The server opens HTTPS to pass a request on, so it can read what goes through, like any reverse proxy. Use a server that you trust
* Whoever has the key can answer for the app, so treat it like a password. A key that you change or take out ends its connections, with the next reload if it is in the Nginrfile
* The server can only reach what `--to` names, and nothing else at home
* The tunnel uses the HTTPS port of the server, so there is no other port to open
* If the connection is lost, home connects again by itself. Until then visitors get an error, after a few seconds or up to 25 if the line went silent, and [`notify`](notify.md) can tell you
* A CDN in front of the server does not let the tunnel through. Use a name that leads straight to the server, such as `direct.example.com` with a site of its own
* HTTP and WebSockets go through it. `tcp/` and `udp/` sites do not (yet)
