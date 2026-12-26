# Load balancing

Write all copies of your app, and nginr shares the requests between them.

```
example.com {
	reverse_proxy 10.0.0.5:3000 10.0.0.6:3000 {
		lb_policy smart
		health_uri /health
	}
}
```

## Which one to take

| `lb_policy` | Who gets the next request |
|---|---|
| `smart` (experimental) | The copy that will answer soonest |
| `round_robin` | Each in turn. `10.0.0.5:3000 weight=3` gets three times as much |
| `least_conn` | The one with the fewest open requests |
| `sticky` | The same copy as before, by a cookie |
| `ip_hash` | The same copy for the same address |

Take `smart` if you do not know. Take `sticky` if your app keeps logins or files in its own memory. Without `lb_policy` the copy is picked at random. `tcp/` and `udp/` sites have the same ones, except `sticky`.

## What smart looks at

* How long a copy usually takes to answer, and how many requests are open there
* Failures. A copy that fails at once looks fast to `least_conn` and gets the most. Here it gets nearly nothing
* Whether it is new or was down. Then it starts slowly for 30 seconds
* CPU and memory of its machine, if you want

What it knows gets old in seconds, so a slow copy is tried again and gets its part back when it is well. If all copies are slow, all get their part. Answers with 5xx and 429 count as failures.

We sent the same requests to four copies, one of which was slow or broken. The share of failed requests, and the time in which 99 of 100 were answered:

| One of the four | `round_robin` | `least_conn` | `smart` |
|---|---|---|---|
| is 5 times slower | 13%, 3002 ms | 0%, 101 ms | 0%, 22 ms |
| fails at once | 25%, 22 ms | 70%, 22 ms | 0.1%, 22 ms |
| hangs | 25%, 3002 ms | 0%, 22 ms | 0%, 22 ms |
| is as good as the others | 0%, 24 ms | 0%, 22 ms | 0%, 22 ms |

A visitor gave up after 3 seconds, and there were no health checks. Run it yourself with `cargo test --release --test balance -- --ignored --nocapture`.

## CPU and memory (experimental)

nginr can also ask the machines of your apps how busy they are. Make a key with `openssl rand -hex 32` and start this on each of them, with the same nginr program:

```sh
NGINR_AGENT_KEY=<the key> nginr agent
```

```
reverse_proxy 10.0.0.5:3000 10.0.0.6:3000 {
	lb_policy smart {
		agent {env.NGINR_AGENT_KEY}
	}
}
```

From 70% CPU or 90% memory on, a machine gets less. If the agent does not answer, `smart` goes on without it.

It answers on UDP port 7401, or what you set with `--listen` and `agent <key> <port>`. Only nginr has to reach it.

* It tells two numbers and can do nothing else. There is no command it takes
* Questions and answers are encrypted with the key. Without it there is no answer at all, so a scan finds nothing
* An answer fits only its question, so an old one can not be sent again

In a container with limits it tells how close it is to those. It needs Linux. On a Mac it only knows the load.

## See how they do

`nginr_upstream_*` in the [metrics](https://svviitzerland.github.io/nginr/docs/), `curl localhost:2019/upstreams`, or Overview in the [web interface](ui.md).
