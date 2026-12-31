# Web interface

Manage sites, AI providers, keys and bans in your browser. It is a plugin, so without it there is no page and no login on your server.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="../assets/ui-dark.png">
  <img alt="The web interface of nginr with the traffic of three sites" src="../assets/ui-light.png" width="830">
</picture>

## Set it up

```sh
sudo nginr add ui
nginr ui open admin.example.com
nginr ui password
```

Or write the address into the Nginrfile:

```nginr part
admin.example.com {
	ui
}
```

After that run `nginr reload` and set the password in the same way.

`nginr ui password` sets the password of the user `admin`, or makes one if you leave it empty. Until then nobody can sign in. If you forget it, set a new one the same way.

In a container install it with `docker run --rm -v nginr:/data nginrhq/nginr add ui`, and set the password with `docker exec -it nginr nginr ui password`.

## Pages

| Page | What it shows |
|---|---|
| Overview | Traffic, how each copy of your apps is doing, requests and errors by site |
| Sites | Add, change, turn off and remove sites, with a login, a firewall, a limit and allowed networks. With several apps you choose how they share the requests. A website behind a router gets a [tunnel](tunnel.md) here too, and you see which ones are connected |
| AI | [Providers, names for models, and keys](ai.md) with their limits |
| Safety | What was kept out, bans, certificates and plugins |
| Users | Who may come in, what they may do, and your password |

Plugins are only shown, with the sites that use them and the servers they can reach. Adding and removing them stays with `sudo nginr add` on the server, and their settings stay in the Nginrfile. A stolen login can not put new code on your server.

Sites you add here are kept by nginr in its data directory and not in the Nginrfile. Those in the Nginrfile are shown but only changed there. If both have the same address, the Nginrfile counts.

## Users

Add more on the page Users, or in a terminal.

```sh
nginr ui password bob --look
nginr ui list
nginr ui remove bob
```

There are two kinds. One may change everything. The other may only look, which is good for somebody who wants to see the traffic. The log of nginr says who changed what.

## A code from your phone

<sup>experimental</sup>

With an authenticator app a stolen password is not enough. On the page Users choose "Add an app", scan the picture and type the code. From then on you need one each time you sign in. Everybody does this for themselves.

If a phone is lost, somebody who may change everything can remove the app on the page Users, or you do it on the server:

```sh
nginr ui password bob --no-app
```

It needs version 0.4.0 of the plugin, and `sudo nginr add ui` gets the newest one.

## Without a public address

The safest interface is one that nobody else can reach. Put it on the server itself and go there through SSH.

```nginr part
http://localhost:8080 {
	bind 127.0.0.1
	ui
}
```

```sh
ssh -L 8080:localhost:8080 you@your-server
```

Then open `http://localhost:8080`. With a public address you can still say who may come at all, or put a login with Google in front.

```nginr part
admin.example.com {
	allow 203.0.113.7
	deny all
	ui
}
```

## The same in a terminal

This works without the plugin too.

```sh
nginr site add app.example.com localhost:3000
nginr site add example.com /srv/www
nginr site list
nginr site remove app.example.com
```

Options such as `--spa`, `--php`, `--path`, `--balance` and `--health` are in `nginr site add --help`. Folders are only added there and not in the web interface, so that a stolen login can not open the files of the server.

Ports for TCP and UDP are only added there too, with `nginr site add` or [`nginr tunnel add`](tunnel.md). Tunnels need version 0.3.0 of the plugin, and `sudo nginr add ui` gets the newest one.

## Security

- It works only with HTTPS, or on the machine itself
- The first password is set on the server. There is no default one, and no page where the first visitor could choose it
- What somebody may do is checked by nginr for every request, not only by the page
- After five wrong passwords an address has to wait 15 minutes, and after ten wrong codes a user has to
- A code works once. The secret behind it is encrypted on disk
- You are signed out after two hours without use, after a day in any case, and when nginr restarts
- Another website that is open in your browser can not use your login
- It can do what its forms do and no more. It can not read or change the Nginrfile, see files or run commands
- A key of a provider goes in once, encrypted on the way and on disk. It is in no address, no log and no answer, and nobody can read it again. With another address for the provider the key is needed again, so it can not be sent to somebody else
- It loads nothing from other servers

Whoever may change everything can send any site to any app that this server reaches, so give that only to people you trust with the server.

## Limits

Passkeys and security keys do not work (yet). If you need them, put the [login plugin](plugins.md) in front of it.

[← All guides](README.md)
