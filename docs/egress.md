# Egress proxy

An AI agent, a build or a plugin runs code you have not read. The egress proxy lets it reach only the names on your list, and adds API keys on the way so that the program never has them.

> [!NOTE]
> This is experimental, so how it is set up may still change.

## Set it up

```nginr
egress/:3128 {
	allow api.github.com *.npmjs.org
	header api.openai.com Authorization "Bearer {$OPENAI_API_KEY}"
}
```

Tell the program about it:

```sh
export HTTPS_PROXY=http://nginr:3128 HTTP_PROXY=http://nginr:3128
```

In Kubernetes, add the port to `service.insidePorts` of the chart. It is then at `nginr-inside.<namespace>:3128`, only for pods and never on the load balancer.

Most tools and SDKs follow these variables.

> [!IMPORTANT]
> A program can ignore them. Block every other way out with your firewall or a NetworkPolicy.

## Options

| Directive | Meaning |
|---|---|
| `allow <names>` | `example.com`, `*.example.com` or `*`. Ports 80 and 443, or the one you name as in `db.example.com:5432` |
| `header <name> <header> <value>` | Set this header for requests to that name. It is allowed as well |
| `private <networks>` | Private addresses that may be reached, such as `10.0.0.0/8` |
| `clients <networks>` | Who may use the proxy. Private networks if not set |
| `ca <file>` | One more authority to trust for the servers outside |
| `log` | Write down every connection. Refused ones always are |

## Add API keys

To add a header nginr has to read the request, so for these names it answers with a certificate of its own authority. Give the program that authority:

```sh
curl http://nginr:3128/ca.crt -o nginr.crt
export SSL_CERT_FILE=$PWD/nginr.crt         # curl, OpenSSL, Go
export NODE_EXTRA_CA_CERTS=$PWD/nginr.crt   # Node
export REQUESTS_CA_BUNDLE=$PWD/nginr.crt    # Python requests
```

`SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE` replace the usual authorities. Add yours to a copy of the usual file if the program also talks to names without a key.

SDKs often want some key. Give them any text, nginr puts the real one in its place. The key only goes over HTTPS, only to that exact name, and never shows up in the log. All other connections pass through unread.

## What it blocks

- Names that are not on the list
- Private addresses, also when a public name leads there, such as the metadata service of a cloud
- A connection to port 443 that says one name to the proxy and another one in TLS

## Limits

- On other ports nginr does not check the name in TLS for connections it passes through
- A name on the list can still take data out, so keep the list short. `*.example.com` includes every name that somebody else can get there

[← All guides](README.md)
