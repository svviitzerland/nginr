# Tunnel

Put an app online that is behind a router, through a server of yours. No port is opened, and it works without a public address of your own.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

You install [nginr on both machines](install.md), and `cloud.example.com` points at the server.

1. **On the server**, where nginr is running, add the name:

   ```sh
   nginr tunnel add cloud.example.com
   ```

   It shows a key, only this once, and the command for the next step.

2. **On the machine with your app** run that command with the port of the app:

   ```sh
   export NGINR_TUNNEL_KEY=<your tunnel key>
   nginr tunnel cloud.example.com --to localhost:8080
   ```

It says `connected` and the site is online. `--to` can also be another machine in that network, such as `192.168.1.20:8123`.

If you lost the key, run `nginr tunnel remove cloud.example.com` and add it again. The old key ends with that.

### In the Nginrfile

The same without `nginr tunnel add`, for example to add a login or limits. Make a key with `openssl rand -hex 32`, put it in the place of `<your tunnel key>` and run `nginr reload`:

```nginr
{
	tunnel cloud <your tunnel key>
}

cloud.example.com {
	reverse_proxy tunnel/cloud
}
```

To keep it out of the file, write `{$TUNNEL_KEY}` and set it in the environment of nginr. The other command is the same. The name of the tunnel is the first part of the address, and `--name` sets another one.

### Start it with the machine

Put this into `/etc/systemd/system/nginr-tunnel.service` and run `sudo systemctl enable --now nginr-tunnel`:

```ini
[Service]
ExecStart=/usr/local/bin/nginr tunnel cloud.example.com --to localhost:8080
Environment=NGINR_TUNNEL_KEY=<your tunnel key>
Restart=always
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

## TCP and UDP

SSH, a database or a game gets a port of the server, with TCP or UDP. Add it to the tunnel on the server:

```sh
nginr tunnel add tcp/:2222 udp/:51820 --name cloud
```

It shows what to add on the machine with your app. Each port is a name there, and you say where it leads:

```sh
nginr tunnel cloud.example.com --to localhost:8080 \
  --to 2222=localhost:22 \
  --udp 51820=localhost:51820
```

Now `ssh -p 2222 you@cloud.example.com` reaches the SSH server of that machine. The ports can also come with the address, as in `nginr tunnel add cloud.example.com tcp/:2222`. If the server has a firewall, open them there.

In the Nginrfile you choose the names, and all that a [`tcp/` or `udp/` site](https://svviitzerland.github.io/nginr/docs/#tcp) can do works too:

```nginr
{
	tunnel cloud <your tunnel key>
}

tcp/:2222 {
	proxy tunnel/cloud/ssh
	allow 203.0.113.0/24
	deny all
}

udp/:51820 {
	proxy tunnel/cloud/vpn
}
```

Here it is `--to ssh=localhost:22 --udp vpn=localhost:51820`.

> [!WARNING]
> Such a port is open to everybody on the internet. Give a database a password or an `allow` as above.

The app sees `nginr tunnel` as its client. With `proxy_protocol v2` inside `proxy` it learns who it was, if it can read that.

## Several apps

One tunnel can lead to many. Add the next address with the name of the tunnel, and it says what to add on the other side:

```sh
nginr tunnel add blog.example.com --name cloud
```

That is `--to blog=localhost:3000`, and `reverse_proxy tunnel/cloud/blog` in an Nginrfile. Without `--name` an address gets a tunnel and a key of its own, for an app on another machine.

All that `reverse_proxy` can do works here as well, such as limits, a login, `health_uri` or a second app to fall back to:

```nginr part
reverse_proxy tunnel/one tunnel/two {
	lb_policy first
}
```

## Security

- Visitors only see the address of the server. The app finds the address of the visitor in `X-Forwarded-For`
- The way between both machines is encrypted. The server opens HTTPS to pass a request on, so it can read what goes through, like any reverse proxy. Use a server that you trust
- Whoever has the key can answer for the app, so treat it like a password. A key that you change or take out ends its connections, with the next reload if it is in the Nginrfile
- The server can only reach what `--to` and `--udp` name

## Limits

- The tunnel uses the HTTPS port of the server, so there is no other port to open
- If the connection is lost, it connects again by itself. Until then visitors get an error, after a few seconds or up to 25 if the line went silent, and [`notify`](notify.md) can tell you
- A CDN in front of the server does not let the tunnel through. Use a name that leads straight to the server, such as `direct.example.com` with a site of its own
- UDP travels inside a TCP connection. If the line loses packets, a game or a call notices that more than without a tunnel. All visitors go through your server, never straight to the app

[← All guides](README.md)
