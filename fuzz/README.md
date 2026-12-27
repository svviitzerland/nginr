# Fuzzing

Fuzzing feeds nginr random input to find crashes. There are targets for everything that reads bytes from outside: requests, responses, HPACK, whole HTTP/1 and HTTP/2 connections, FastCGI, the PROXY protocol, paths, the Nginrfile and the nginx converter.

```sh
cargo install cargo-fuzz
python3 fuzz/seeds.py                          # starting inputs, once
cargo fuzz run -s none h1 -- -max_total_time=60
```

`-s none` works with stable Rust. With nightly, leave it out to have AddressSanitizer look along.

An input that breaks something ends up in `fuzz/artifacts/<target>/`. Please turn it into a normal test next to the code it breaks, and see [CONTRIBUTING.md](../CONTRIBUTING.md) for the pull request.
