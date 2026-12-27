# Contributing

Bug reports, ideas and pull requests are welcome.

## Report a bug or an idea

[Open an issue](https://github.com/svviitzerland/nginr/issues). For a bug, add the output of `nginr version`, the part of your Nginrfile that shows it, and what you expected. Remove keys and passwords first.

Security problems go through [a private report](SECURITY.md).

## Build and test

You need the stable version of [Rust](https://rustup.rs).

```sh
cargo build
cargo run -- file-server --root . --browse
```

CI runs these for every pull request that changes code:

```sh
cargo fmt --check
cargo clippy --all-targets --locked
cargo test --locked
```

`cargo test --test docs` checks the configs and links in the guides. Code that reads bytes from outside also has [fuzz targets](fuzz/README.md).

## Open a pull request

1. For a larger change, open an issue first, so we agree on the way
2. Branch from `dev` and open the pull request against `dev`
3. Use a [conventional commit](https://www.conventionalcommits.org) as the title, such as `fix: keep the port in redirects`
4. Add a test for what you changed, and update the guide if people will notice it

## Write a guide

All guides in `docs` have the same format, so people find things in the same place:

1. A title, then one to three sentences on what it is for
2. The note `This is experimental, so how it is set up may still change.` if it is
3. `## Set it up` first, then one section for each topic
4. `## Security` and `## Limits` at the end, if there is something to say
5. The link back to all guides

A migration guide has `## Side by side` and ends with `## What nginr can not do (yet)`.

For the details:

- Lists use `-`, and an item has no full stop at the end
- Every code block names its language. `nginr` is a whole config that has to load, `nginr part` is a piece of one
- Every column of a table has a title
- In tables and lists, `<sup>experimental</sup>` marks what is experimental

`cargo test --test docs` checks this.

## Find your way around

| Folder | What is in it |
|---|---|
| `src/config` | Reads the Nginrfile |
| `src/server`, `src/fast` | Workers, reloads and the HTTP engines |
| `src/http` | Directives and how a request goes through them |
| `src/proxy` | Reverse proxy, load balancing, TCP, UDP and tunnels |
| `src/ai` | AI gateway |
| `src/apps`, `src/kubernetes` | Finds apps in Docker, Nomad and Kubernetes |
| `src/tls` | Certificates |
| `tests` | Tests that run a whole server |
| `docs` | The guides |
| `site` | The website and the reference |

[DeepWiki](https://deepwiki.com/svviitzerland/nginr) explains the code in more depth.
