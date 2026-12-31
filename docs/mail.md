# Mail proxy

One address for reading and sending mail, in front of your mail servers. nginr looks after the certificate, checks who logs in and passes the connection on.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

You need a mail server that is running already, such as Dovecot with Postfix, and `mail.example.com` points at nginr.

```sh
nginr site add mail/mail.example.com 10.0.0.5
```

Or in the Nginrfile:

```nginr
mail/mail.example.com {
	proxy 10.0.0.5
}
```

That opens three ports, all encrypted from the first byte:

| Port | Protocol | What for |
|---|---|---|
| 993 | IMAP | Reading mail |
| 995 | POP3 | Fetching mail |
| 465 | SMTP | Sending mail |

In the mail program people enter `mail.example.com`, their name and their password, as before. The mail server decides if the password is right, so there are no users to set up in nginr.

## The way to the mail server

| Address | How nginr connects |
|---|---|
| `10.0.0.5` | Without encryption, on ports 143, 110 and 587 |
| `starttls://10.0.0.5` | The same ports, encrypted before the login |
| `tls://10.0.0.5` | Encrypted from the first byte, on ports 993, 995 and 465 |

Many mail servers refuse a login without encryption. Then the log of nginr says so, and `starttls://` or `tls://` is what you need. The certificate of the server has to be valid for the name you write. For one of your own there are `tls_trust_pool`, `tls_server_name` and `tls_insecure_skip_verify`, as in `reverse_proxy`.

Protocols can go to different servers, and only those you name are opened:

```nginr part
mail/mail.example.com {
	imap dovecot.internal:143
	smtp starttls://postfix.internal {
		tls_trust_pool file /etc/nginr/mail-ca.pem
	}
}
```

## Several mail servers

The name somebody logs in with can decide. The first `user` that fits counts, and `proxy` is for everybody else:

```nginr
mail/mail.example.com {
	user *@shop.example {
		proxy 10.0.0.6
	}
	user boss@example.com {
		proxy 10.0.0.7
	}
	proxy 10.0.0.5
}
```

Several servers after one `proxy` share the connections, with the same [`lb_policy`](load-balancing.md) as elsewhere. If one can not be reached, the next one is asked.

## Your own login service

A service can decide who gets in and where their mail is. It speaks what nginx calls `auth_http`, so one you have already keeps working:

```nginr
mail/mail.example.com {
	auth http://127.0.0.1:9000/auth {
		header X-Key <your auth key>
	}
}
```

nginr sends `Auth-User`, `Auth-Pass`, `Auth-Protocol`, `Client-IP` and `Auth-Login-Attempt`. The service answers with these headers:

| Header | Meaning |
|---|---|
| `Auth-Status` | `OK`, or anything else to refuse |
| `Auth-Server`, `Auth-Port` | Where the mail is. Without them `proxy` and `user` decide |
| `Auth-User`, `Auth-Pass` | Another name or password for that server |
| `Auth-Wait` | Seconds until the client hears that it was refused |

## Options

| Directive | Meaning |
|---|---|
| `listen <protocols>` | `imaps`, `pop3s`, `smtps`, and `imap`, `pop3`, `smtp` with STARTTLS on 143, 110 and 587. Another port goes behind it, as in `imaps:1993` |
| `ban <count> in <time> for <time>` | When an address is shut out. `20 in 10m for 10m` if not set, `off` turns it off |
| `allow`, `deny` | Who may connect, as for websites |
| `tls <cert> <key>` | A certificate you have already |
| `bind <address>` | Listen only there |
| `proxy_protocol v1` or `v2` | Below `proxy`, `imap`, `pop3` or `smtp`. Tells the mail server the address of the client |

Several names can share a site, as in `mail/mail.example.com mail/imap.example.com`.

## Security

- No password is taken before the connection is encrypted
- After 3 wrong logins the connection ends, and after 20 in ten minutes the address is shut out for ten minutes. `curl localhost:2019/bans` shows them
- Bans are shared with websites that use `ban`
- A name or password with a line break in it is refused, so no command can hide in one

## Limits

- It is for people who log in. Mail from other mail servers comes in on port 25 without a login, and for that there is `tcp/:25` with `proxy_protocol`
- Logins with a name and a password (`PLAIN` and `LOGIN`), not with a token such as `XOAUTH2`
- Without `proxy_protocol` the mail server sees the address of nginr, so tools like fail2ban on the mail server would block nginr itself

[← All guides](README.md)
