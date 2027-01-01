# Install

nginr runs on Linux and macOS, on x86_64 and ARM64.

| Way | Good for |
|---|---|
| [Script](#script) | A server or your own computer |
| [Docker](#docker) | Containers |
| [Kubernetes and Nomad](#kubernetes-and-nomad) | Clusters |
| [By hand](#by-hand) | Checking each step yourself |
| [From source](#from-source) | Changing the code |

On a server, also let it [start with the machine](#start-with-the-machine).

## Script

```sh
curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
```

It picks the right binary, checks its SHA-256 checksum and installs it to `/usr/local/bin`. On Linux it also lets nginr bind ports 80 and 443 without root.

Set `NGINR_VERSION=v0.7.5` for a certain version, or `NGINR_INSTALL_DIR=$HOME/.local/bin` for another folder.

## Docker

The image is a download of about 10 MB. It holds one static binary, runs without root and works on a read only disk.

```sh
docker run -d --name nginr -p 80:80 -p 443:443 \
  -v ./Nginrfile:/etc/nginr/Nginrfile:ro -v ./public:/srv:ro -v nginr:/data \
  nginrhq/nginr
```

Keep the `/data` volume, it holds your certificates. After you change the config run `docker exec nginr nginr reload`. There is a [compose file](../docker/compose.yaml) to copy from. The same image is on GitHub as `ghcr.io/svviitzerland/nginr`.

nginr can also find your containers by itself. One label on each is enough, see [Docker](platforms/docker.md) and [Docker Swarm](platforms/swarm.md).

## Kubernetes and Nomad

> [!NOTE]
> This is experimental, so how it is set up may still change.

```sh
helm install nginr oci://ghcr.io/svviitzerland/charts/nginr -n nginr --create-namespace \
  --set-string config.global="email you@example.com"
```

Then one line puts an app online, see [Kubernetes](platforms/kubernetes.md). For Nomad there is a job file, see [Nomad](platforms/nomad.md).

## Start with the machine

On Linux with systemd. Put your config in `/etc/nginr/Nginrfile` first.

```sh
sudo curl -fsSLo /etc/systemd/system/nginr.service \
  https://raw.githubusercontent.com/svviitzerland/nginr/main/dist/nginr.service
sudo systemctl daemon-reload
sudo systemctl enable --now nginr
```

`sudo systemctl reload nginr` loads a changed config and `journalctl -u nginr` shows the log.

The service runs as a user of its own with few rights. To let it use the socket of PHP-FPM, or read certificates that only a group may read, run `sudo systemctl edit nginr` and name the group.

```ini
[Service]
SupplementaryGroups=www-data
```

Then `sudo systemctl restart nginr`.

## By hand

Download a binary from [Releases](https://github.com/svviitzerland/nginr/releases), check where it was built and put it on your `PATH`.

```sh
gh attestation verify nginr-v0.7.5-x86_64-unknown-linux-gnu.tar.gz --repo svviitzerland/nginr
tar xzf nginr-v0.7.5-x86_64-unknown-linux-gnu.tar.gz
sudo install -m 755 nginr-v0.7.5-x86_64-unknown-linux-gnu/nginr /usr/local/bin/
sudo setcap cap_net_bind_service=+ep /usr/local/bin/nginr
```

## From source

```sh
git clone https://github.com/svviitzerland/nginr
cd nginr
cargo build --release
```

The binary is `target/release/nginr`.

[← All guides](README.md)
