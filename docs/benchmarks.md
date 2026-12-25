# Benchmarks

Same 4 vCPU AWS Graviton3 server, same files, same backend. nginx and Caddy tuned as their own docs suggest. Requests per second unless noted, median of three runs. This is the nginr build that follows 0.4.0, against nginx 1.31.11 and Caddy 2.11.9, all with HTTP/3 switched on.

| Test | **nginr** | nginx 1.31 | Caddy 2 | vs nginx |
|---|---:|---:|---:|---:|
| Static file, 1 KB | **714k** | 398k | 56k | 1.8x |
| Static file with access log | **610k** | 382k | 41k | 1.6x |
| Static file, 10k connections | **552k** | 316k | 48k | 1.7x |
| HTTPS, HTTP/1.1 | **528k** | 295k | 61k | 1.8x |
| HTTPS, HTTP/2 | **1.27M** | 459k | 29k | 2.8x |
| HTTPS, HTTP/3 | **741k** | 430k | 32k | 1.7x |
| New TLS connections | **18.0k** | 9.3k | 7.5k | 1.9x |
| Reverse proxy | **280k** | 244k | 31k | 1.15x |
| Reverse proxy, HTTP/3 | **271k** | 235k | 17k | 1.15x |
| gzip JSON | **693k** | 47k | 29k | 15x |
| Memory, idle | **42 MB** | 115 MB | 45 MB | 2.8x less |
| Memory, HTTPS load | **46 MB** | 123 MB | 68 MB | 2.7x less |
| Memory, 10k connections | **66 MB** | 120 MB | 507 MB | 1.8x less |
| Memory, HTTP/3 load | **79 MB** | 190 MB | 142 MB | 2.4x less |

nginr is ahead of nginx in every test above. When the network is the limit, and in the latency of a lightly loaded proxy, the two are level. Two results need context. nginr compresses a file once and reuses the result, while nginx and Caddy compress on every request, and that is the whole gzip gap. In the HTTP/2 test nginr reached the network limit of the machine with three of its four cores in use, so its real ceiling is higher. The full method is in the [docs](https://svviitzerland.github.io/nginr/docs/#benchmarks).

## At the same request rate

Three identical 1 vCPU machines, one server on each. All three are sent the same number of requests per second at the same moment, and that number is raised step by step. No request failed on any of them.

Plain HTTP, 1 KB file. At 100k requests per second nginr uses 55% of the CPU and nginx 88%. Caddy stops keeping up at 17k and nginx at 117k. nginr still answers 193k.

![Requests answered, p99 latency, CPU and memory over HTTP](../assets/bench-static.png)

HTTPS, same file. At 70k requests per second nginr uses 55% of the CPU and nginx 86%. Caddy stops keeping up at 17k and nginx at 83k. nginr answers 129k with a p99 of 8 ms, and 131k at most.

![Requests answered, p99 latency, CPU and memory over HTTPS](../assets/bench-tls.png)

HTTP/3, same file. Up to 20k requests per second nginr and nginx use about the same CPU. At 40k nginr uses 83% and nginx all of it. Caddy stops keeping up at 10k and nginx at 111k. nginr still answers 181k.

![Requests answered, p99 latency, CPU and memory over HTTP/3](../assets/bench-h3.png)

Once a server gets more requests than it can answer they queue up, which is why its latency climbs into seconds.
