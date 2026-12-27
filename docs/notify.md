# Notifications

Get a message on Telegram, Discord, Slack or ntfy when an app is down, a certificate runs out or a [tunnel](tunnel.md) is lost.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

```console
$ nginr notify add telegram
Token of the bot, from @BotFather (stays hidden): <your bot token>
Number of the chat (stays hidden): <your chat number>
```

It asks for both one after the other, sends you a first message and keeps them encrypted. It works at once, with no reload. If the message does not arrive, nothing is saved.

For the number of the chat, write to your bot once and open `https://api.telegram.org/bot<your bot token>/getUpdates`. It is the `id` under `chat`.

```sh
nginr notify list
nginr notify test
nginr notify remove telegram
```

Or write it into the Nginrfile:

```nginr
{
	notify webhook https://example.com/hook
}

app.example.com {
	reverse_proxy localhost:3000
}
```

## Services

| Where to | By command | In the Nginrfile |
|---|---|---|
| Telegram | `nginr notify add telegram` | `notify telegram <token of the bot> <chat>` |
| Discord | `nginr notify add discord` | `notify discord <address of the webhook>` |
| Slack | `nginr notify add slack` | `notify slack <address of the webhook>` |
| ntfy | `nginr notify add ntfy` | `notify ntfy https://ntfy.sh/<topic>`, with a token after it if you need one |
| Anything else | `nginr notify add webhook` | `notify webhook <address>`, with a token after it if you need one |

You can have several, and `--name` is for a second one of the same kind. Tokens and addresses are secrets. The command asks for them, so they do not stay in the history of your shell. In the Nginrfile better write `{$BOT_TOKEN}` and set it in the environment of nginr. `nginr notify test` writes to all of them, also to those in the Nginrfile.

## Choose what you hear about

By default you hear about these three, once when it starts and once when it is over:

| Word | When |
|---|---|
| `app` | An app can not be reached, or its [health check](features.md) fails, for a minute |
| `certificate` | One could not be had twice in a row, or runs out soon although nginr should have renewed it. Also for files of your own |
| `tunnel` | It is not connected for a minute |

With `on` you choose, and then only what you write counts:

```sh
nginr notify add telegram \
  --on app --on certificate \
  --on "errors 20 in 5m" \
  --after 3m
```

```nginr part
notify telegram {$BOT_TOKEN} {$CHAT_ID} {
	on app certificate
	on errors 20 in 5m
	on bans 10 in 5m
	on waf 100 in 5m
	after 3m
}
```

`errors` are answers with a status of 500 and above, `bans` are visitors that `ban` shut out, and `waf` is what the firewall refused. `after` is how long something has to be down first.

Several things at once are one message. After a restart of nginr you hear again about what is still wrong, after a reload you do not. If the service can not be reached or has a problem of its own, nginr tries four more times within about 13 minutes. What fails is in its log.

## Use the webhook

nginr reacts to visitors by itself, with `ban`, `rate_limit` and `waf`. For anything else, let a program of yours take the webhook. It gets this:

```json
{
  "host": "web1",
  "text": "nginr on web1\n🔴 app http://localhost:3000 is down: Connection refused (os error 111)",
  "events": [
    {
      "kind": "app",
      "name": "http://localhost:3000",
      "ok": false,
      "text": "app http://localhost:3000 is down: Connection refused (os error 111)"
    }
  ]
}
```

For Prometheus, `/metrics` has `nginr_certificate_expiry_timestamp_seconds`, `nginr_tunnel_up` and `nginr_upstream_healthy`.

## Limits

nginr can not tell you that it is down itself, or that its machine is. Let a service from outside look at your site for that.

[← All guides](README.md)
