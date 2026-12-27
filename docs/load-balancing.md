# Load balancing

Write all copies of your app, and nginr shares the requests between them.

## Set it up

```nginr
example.com {
	reverse_proxy 10.0.0.5:3000 10.0.0.6:3000 {
		lb_policy smart
		health_uri /health
	}
}
```

## Choose a policy

| `lb_policy` | Who gets the next request |
|---|---|
| `smart` <sup>experimental</sup> | The copy that will answer soonest |
| `round_robin` | Each in turn, the default. `10.0.0.5:3000 weight=3` gets three times as much |
| `least_conn` | The one with the fewest open requests |
| `sticky` | The same copy as before, by a cookie |
| `ip_hash` | The same copy for the same address |

Not sure? Take `smart`. Take `sticky` if your app keeps logins or files in its own memory. Without `lb_policy` you get `round_robin`. `tcp/` and `udp/` sites have the same ones, except `sticky`.

## How smart decides

- How long a copy usually takes to answer, and how many requests are open there
- Failures. A copy that fails at once looks fast to `least_conn` and gets the most. Here it gets nearly nothing
- Whether it is new or was down. Then it starts slowly for 30 seconds
- CPU and memory of its machine, if you want

What it knows gets old in seconds, so a slow copy is tried again and gets its part back when it is well. If all copies are slow, all get their part. Answers with 5xx and 429 count as failures.

We sent the same requests to four copies, one of which was slow or broken. The share of failed requests, and the time in which 99 of 100 were answered:

| One of the four | `round_robin` | `least_conn` | `smart` |
|---|---|---|---|
| is 5 times slower | 13%, 3003 ms | 0%, 102 ms | 0%, 22 ms |
| fails at once | 25%, 24 ms | 70%, 22 ms | 0.1%, 22 ms |
| hangs | 25%, 3003 ms | 0%, 22 ms | 0%, 22 ms |
| is as good as the others | 0%, 26 ms | 0%, 22 ms | 0%, 22 ms |

A visitor gave up after 3 seconds, and there were no health checks. Run it yourself with `cargo test --release --test balance -- --ignored --nocapture`.

## CPU and memory

> [!NOTE]
> This is experimental, so how it is set up may still change.

nginr can also ask your app servers how busy they are. Then nginr is installed on both sides, with a different job on each:

| Where | What it does | What you do there |
|---|---|---|
| The nginr server | Takes the visitors and asks the agents | Write the key into the Nginrfile |
| Each app server | Runs your app, and next to it `nginr agent` | Install nginr and start the agent. No Nginrfile |

Without this only the nginr server needs nginr, and `smart` works as well.

1. **On the nginr server** make a key, the same for all: `openssl rand -hex 32`
2. **On each app server** [install nginr](install.md) and start the agent:

   ```sh
   NGINR_AGENT_KEY=<your agent key> nginr agent
   ```

3. **On the nginr server** write the key into the Nginrfile and run `nginr reload`:

   ```nginr part
   reverse_proxy 10.0.0.11:3000 10.0.0.12:3000 {
   	lb_policy smart {
   		agent <your agent key>
   	}
   }
   ```

4. **On each app server** open UDP port 7401 for the nginr server only

If an agent does not answer, the log of nginr says so after a few seconds. To keep the key out of the file, write `{$NGINR_AGENT_KEY}` and set it in the environment of nginr.

To start the agent with the machine, stop the one from step 2, put this into `/etc/systemd/system/nginr-agent.service` on each app server and run `sudo systemctl enable --now nginr-agent`:

```ini
[Service]
ExecStart=/usr/local/bin/nginr agent
Environment=NGINR_AGENT_KEY=<your agent key>
Restart=always
DynamicUser=yes

[Install]
WantedBy=multi-user.target
```

If your app runs in a container with an address of its own, run the agent inside that container, since nginr asks at the address of the app.

From 70% CPU or 90% memory on, a machine gets less. If the agent does not answer, `smart` goes on without it.

The port is 7401, or what you set with `--listen` and `agent <key> <port>`.

- It tells two numbers and can do nothing else. There is no command it takes
- Questions and answers are encrypted with the key. Without it there is no answer at all, so a scan finds nothing
- An answer fits only its question, so an old one can not be sent again

In a container with limits it tells how close it is to those. It needs Linux. On a Mac it only knows the load.

## Watch your copies

`nginr_upstream_*` in the [metrics](https://svviitzerland.github.io/nginr/docs/), `curl localhost:2019/upstreams`, or Overview in the [web interface](ui.md).

[← All guides](README.md)
