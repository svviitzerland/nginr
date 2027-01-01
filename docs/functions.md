# Functions

Run your own small AWS Lambda. [fire](https://github.com/svviitzerland/fire) starts your code in a virtual machine when somebody visits and stops it when nobody does. nginr gives it a domain and HTTPS.

> [!NOTE]
> fire is new. Run your own code on it, and not that of strangers (yet).

## Put code online

You need a Linux server with KVM, and the domain has to point at it. [Install fire](https://github.com/svviitzerland/fire#install) first.

```python
# hello.py
def handler(event):
    return {"hello": "world"}
```

```sh
fire deploy hello.py --domain api.example.com
```

It is online at `https://api.example.com`. A whole project or a Docker image works the same way.

## With the nginr you have

If nginr runs on the server, fire adds the site to it through the admin API, as `nginr site add` does. Your other sites stay as they are, and a domain that nginr has already is refused. Without nginr, fire downloads it and runs it for you.

`nginr site list` shows the function next to your other sites. A login, a limit or the firewall is set in the [web interface](ui.md), and stays when you deploy again.

## Take it offline

```sh
fire undeploy hello
```

The site is gone from nginr too.

## Limits

- fire needs the admin API at its usual address, `localhost:2019`
- A name that is in the Nginrfile stays with the Nginrfile

[← All guides](README.md)
