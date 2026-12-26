#!/bin/sh
# nginr installer: downloads a release binary, verifies its SHA-256 checksum and installs it.
#   curl -fsSL https://raw.githubusercontent.com/svviitzerland/nginr/main/install.sh | sh
# Options (environment): NGINR_VERSION=v0.6.0  NGINR_INSTALL_DIR=/usr/local/bin
set -eu

REPO="svviitzerland/nginr"
DIR="${NGINR_INSTALL_DIR:-/usr/local/bin}"

say() { printf '%s\n' "$*"; }
fail() { say "nginr install: $*" >&2; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"; }

need curl
need tar
need uname

case "$(uname -s)" in
  Linux) os=unknown-linux-gnu ;;
  Darwin) os=apple-darwin ;;
  *) fail "unsupported OS $(uname -s). Download a binary from https://github.com/$REPO/releases" ;;
esac
case "$(uname -m)" in
  x86_64 | amd64) arch=x86_64 ;;
  aarch64 | arm64) arch=aarch64 ;;
  *) fail "unsupported CPU $(uname -m)" ;;
esac
# The usual Linux build needs glibc 2.35. Alpine and older systems get the static one.
if [ "$os" = unknown-linux-gnu ]; then
  glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | sed 's/.* //') || glibc=
  major=${glibc%%.*} minor=${glibc#*.}
  if [ -z "$glibc" ] || [ "$major" -lt 2 ] || { [ "$major" -eq 2 ] && [ "${minor%%.*}" -lt 35 ]; }; then
    os=unknown-linux-musl
  fi
fi
target="$arch-$os"

version="${NGINR_VERSION:-}"
if [ -z "$version" ]; then
  version=$(curl -fsSL -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest" | sed 's#.*/tag/##')
fi
case "$version" in v*) ;; *) fail "could not find the latest release" ;; esac

name="nginr-$version-$target"
base="https://github.com/$REPO/releases/download/$version"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

say "Downloading nginr $version for $target"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/$name.tar.gz" "$base/$name.tar.gz"
curl -fsSL --proto '=https' --tlsv1.2 -o "$tmp/SHA256SUMS" "$base/SHA256SUMS"

say "Verifying checksum"
expected=$(grep " $name.tar.gz\$" "$tmp/SHA256SUMS" | cut -d' ' -f1)
[ -n "$expected" ] || fail "no checksum for $name.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$tmp/$name.tar.gz" | cut -d' ' -f1)
else
  actual=$(shasum -a 256 "$tmp/$name.tar.gz" | cut -d' ' -f1)
fi
[ "$expected" = "$actual" ] || fail "checksum mismatch, refusing to install"

tar xzf "$tmp/$name.tar.gz" -C "$tmp"
if [ -w "$DIR" ]; then
  install -m 755 "$tmp/$name/nginr" "$DIR/nginr"
else
  say "Installing to $DIR (needs sudo)"
  sudo install -m 755 "$tmp/$name/nginr" "$DIR/nginr"
fi

if [ "$(uname -s)" = Linux ] && command -v setcap >/dev/null 2>&1; then
  sudo setcap cap_net_bind_service=+ep "$DIR/nginr" 2>/dev/null && say "Allowed nginr to bind ports 80 and 443 without root"
fi

say "Installed $("$DIR/nginr" version 2>/dev/null || echo nginr) to $DIR/nginr"
