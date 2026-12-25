# Benchmarks

Same 4 vCPU AWS Graviton3 server, same files, same backend. nginx and Caddy tuned as their own docs suggest. Requests per second unless noted, median of three runs.

| Test | **nginr** | nginx 1.31 | Caddy 2 | vs nginx |
|---|---:|---:|---:|---:|
| Static file, 1 KB | **732k** | 399k | 60k | 1.8x |
| Static file with access log | **610k** | 380k | 42k | 1.6x |
| Static file, 10k connections | **536k** | 321k | 51k | 1.7x |
| HTTPS, HTTP/1.1 | **529k** | 294k | 63k | 1.8x |
| HTTPS, HTTP/2 | **1.30M** | 461k | 30k | 2.8x |
| New TLS connections | **18.4k** | 9.4k | 7.5k | 2.0x |
| Reverse proxy | **309k** | 245k | 32k | 1.3x |
| gzip JSON | **702k** | 48k | 30k | 15x |
| Memory, idle | **27 MB** | 134 MB | 48 MB | 5x less |
| Memory, HTTPS load | **43 MB** | 153 MB | 100 MB | 3.6x less |
| Memory, 10k connections | **61 MB** | 141 MB | 513 MB | 2.3x less |

nginr is ahead of nginx in every test and far ahead of Caddy. Two results need context. nginr compresses a file once and reuses the result, while nginx and Caddy compress on every request, and that is the whole gzip gap. In the HTTP/2 test nginr reached the network limit of the machine with a little over half its CPU in use, so its real ceiling is higher. The full method is in the [docs](https://svviitzerland.github.io/nginr/docs/#benchmarks).

## At the same request rate

Three identical 1 vCPU machines, one server on each. All three are sent the same number of requests per second at the same moment, and that number is raised step by step. No request failed on any of them.

Plain HTTP, 1 KB file. At 100k requests per second nginr uses 51% of the CPU and nginx 90%. Caddy stops keeping up at 17k and nginx at 116k. nginr still answers 199k.

![Requests answered, p99 latency, CPU and memory over HTTP](../assets/bench-static.png)

HTTPS, same file. At 70k requests per second nginr uses 52% of the CPU and nginx 88%. Caddy stops keeping up at 16k and nginx at 82k. nginr still answers 138k with a p99 of 6 ms.

![Requests answered, p99 latency, CPU and memory over HTTPS](../assets/bench-tls.png)

Once a server gets more requests than it can answer they queue up, which is why its latency climbs into seconds.
