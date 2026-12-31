#!/bin/sh
# Renders the pictures of .github/og.html to site/assets/og. Needs Chrome and Python.
# Usage: .github/scripts/og.sh [page...]
set -eu
cd "$(dirname "$0")/../.."
chrome=${CHROME:-/Applications/Google Chrome.app/Contents/MacOS/Google Chrome}
[ $# -gt 0 ] || set -- home architecture web-server reverse-proxy tunnel load-balancer mail-proxy ai-gateway platforms plugins docs
tmp=$(mktemp -d)
python3 -m http.server 18123 --bind 127.0.0.1 >/dev/null 2>&1 &
server=$!
trap 'kill $server; wait $server 2>/dev/null || true; rm -rf "$tmp"' EXIT
sleep 1
mkdir -p site/assets/og
for page; do
    to=site/assets/og/$page.png
    [ "$page" != home ] || to=site/assets/og.png
    "$chrome" --headless=new --user-data-dir="$tmp/$page" --hide-scrollbars --window-size=1200,630 \
        --force-device-scale-factor=1 --virtual-time-budget=6000 --no-first-run \
        --screenshot="$PWD/$to" \
        "http://127.0.0.1:18123/.github/og.html?page=$page" >/dev/null 2>&1
    echo "$to"
done
