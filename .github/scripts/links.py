#!/usr/bin/env python3
"""Every link of ours leads somewhere: on the website, in the guides and to our own
repositories, also those the scripts of the website put together. Links to others are not
looked at, a page of theirs that is down should not stop ours.

  python3 .github/scripts/links.py
"""

import glob
import html
import json
import os
import re
import sys
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import unquote, urljoin, urlparse

SITE = "https://svviitzerland.github.io/nginr/"
REPO = "https://github.com/svviitzerland/nginr/"
RAW = "https://raw.githubusercontent.com/svviitzerland/"
OURS = ("https://github.com/svviitzerland/", RAW)

bad = set()
online = {}


def text(f):
    with open(f, encoding="utf-8") as h:
        return h.read()


def there(src, path, anchor, url):
    if os.path.isdir(path) and path.startswith("site"):
        path = os.path.join(path, "index.html")
    # made by llms.py when the website is published
    made = path in ("site/llms-full.txt", "site/docs/index.html.md")
    if not os.path.exists(path):
        if not made:
            bad.add((src, url, "not there"))
    elif anchor and path.endswith(".html"):
        if unquote(anchor) not in re.findall(r'\bid="([^"]+)"', text(path)):
            bad.add((src, url, "no such part on the page"))


def look(src, url):
    u = urlparse(url)
    if url.startswith(SITE):
        there(src, "site/" + unquote(u.path)[len("/nginr/") :], u.fragment, url)
    elif m := re.match(re.escape(REPO) + r"(?:blob|tree)/main/([^#?]*)", url):
        there(src, unquote(m[1]), "", url)
    elif url.startswith(RAW + "nginr/main/"):
        there(src, unquote(url[len(RAW + "nginr/main/") :]), "", url)
    elif url.startswith(OURS):
        online.setdefault(url.split("#")[0], src)


for f in glob.glob("site/**/*.html", recursive=True):
    base = SITE + f[5:].removesuffix("index.html")
    for a in re.findall(r'(?:href|src|content)="([^"]+)"', text(f)):
        a = html.unescape(a)
        if re.match(r"https?:|\.|/|#(?![0-9a-fA-F]{6}$)", a):
            look(f, urljoin(base, a))

for f in ["README.md", *glob.glob("*.md"), *glob.glob("docs/**/*.md", recursive=True)]:
    for a in re.findall(r"\]\(([^)\s]+)\)", text(f)):
        if not re.match(r"[a-z]+:|#", a):
            there(f, os.path.normpath(os.path.join(os.path.dirname(f), a.split("#")[0])), "", a)

more = ["site/llms.txt", *glob.glob("site/assets/*.js"), *glob.glob("*.md")]
more += glob.glob("docs/**/*.md", recursive=True) + glob.glob("src/**/*.rs", recursive=True)
for f in more:
    for u in re.findall(r"https://[^\s\"'`<>)\]\\,|]+", text(f)):
        # one that a script fills in is looked at below
        if not re.search(r"[{$]|…", u):
            look(f, u.rstrip(".;:"))

# the guides that platforms.js links to
for g in re.findall(r"guide: '([^']+)'", text("site/assets/platforms.js")):
    f, _, part = g.partition("#")
    there("site/assets/platforms.js", f"docs/{f}", "", g)
    heads = re.findall(r"^#+ (.+)$", text(f"docs/{f}"), re.M) if os.path.exists(f"docs/{f}") else []
    if part and part not in [re.sub(r"[^\w -]", "", h.lower()).replace(" ", "-") for h in heads]:
        bad.add(("site/assets/platforms.js", g, "no such heading"))

# the button on each plugin, put together as plugins.js does it
HOME = "https://github.com/svviitzerland/nginr-plugins"
with urllib.request.urlopen(RAW + "nginr-plugins/main/index.json", timeout=30) as r:
    for p in json.load(r)["plugins"]:
        own = "ui" if p["name"] == "ui" else f"plugins/{p['name']}"
        url = p.get("setup") or p.get("repo") or f"{HOME}/tree/main/{own}"
        online[url] = f"the plugin {p['name']}"


def get(url):
    why = ""
    for _ in range(3):
        try:
            urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=20)
            return
        except urllib.error.HTTPError as e:
            why = str(e.code)
            if e.code in (404, 410):
                break
        except OSError as e:
            why = str(e)
    # only what is really gone counts, GitHub also says no when it is asked too often
    if why in ("404", "410"):
        bad.add((online[url], url, why))
    else:
        print("could not look at", url, why)


with ThreadPoolExecutor(8) as pool:
    list(pool.map(get, online))

for src, url, why in sorted(bad):
    print(f"{src}: {url} {why}")
if bad:
    sys.exit(1)
print(f"all links are good, {len(online)} of them online")
