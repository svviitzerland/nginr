"""Writes the docs in a form that is easy to read for an AI, next to the website.

site/docs/index.html.md   the docs page as Markdown
site/llms-full.txt        site/llms.txt, that page and the guides in one file

Both are made when the website is published, so they can not fall behind. To see them run
`python3 .github/scripts/llms.py`. site/llms.txt is written by hand.
"""

import re
from html.parser import HTMLParser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SITE = "https://svviitzerland.github.io/nginr/"
RAW = "https://raw.githubusercontent.com/svviitzerland/nginr/main/"
GUIDES = ["platforms/README", "platforms/docker", "platforms/swarm", "platforms/nomad", "platforms/kubernetes", "load-balancing", "tunnel", "functions", "mail", "notify", "ai", "ui", "plugins", "security", "commands", "migrate/nginx", "migrate/caddy"]


class Markdown(HTMLParser):
    """The article of the docs. A tag it does not know is an error and not a gap."""

    PLAIN = {"section", "div", "span", "table", "ul", "details"}

    def __init__(self):
        super().__init__()
        self.out, self.on, self.pre, self.links, self.row = [], False, False, [], None

    def put(self, s):
        self.out.append(s)

    def handle_starttag(self, tag, attrs):
        at = dict(attrs)
        if tag == "article":
            self.on = True
        elif not self.on or tag in self.PLAIN:
            pass
        elif re.fullmatch("h[1-4]", tag):
            self.put("\n\n" + "#" * int(tag[1]) + " ")
        elif tag == "summary":
            self.put("\n\n### ")
        elif tag == "p":
            self.put("\n\n")
        elif tag == "li":
            self.put("\n- ")
        elif tag == "pre":
            self.pre = True
            self.put("\n\n```\n")
        elif tag == "code":
            self.put("" if self.pre else "`")
        elif tag == "b":
            self.put("**")
        elif tag == "sup":
            self.put("(")
        elif tag == "a":
            self.links.append(at["href"])
            self.put("[")
        elif tag == "tr":
            self.row = []
        elif tag in ("td", "th"):
            self.row.append((tag, len(self.out)))
        else:
            raise SystemExit(f"llms.py does not know <{tag}> in the docs")

    def handle_endtag(self, tag):
        if tag == "article":
            self.on = False
        elif not self.on:
            pass
        elif tag == "pre":
            self.pre = False
            self.put("\n```")
        elif tag == "code":
            self.put("" if self.pre else "`")
        elif tag == "b":
            self.put("**")
        elif tag == "sup":
            self.put(")")
        elif tag == "a":
            to = self.links.pop()
            if to.startswith("#"):
                to = SITE + "docs/" + to
            elif to.startswith("../"):
                to = SITE + to[3:]
            elif "://" not in to:
                to = SITE + "docs/" + to
            self.put(f"]({to})")
        elif tag in ("td", "th"):
            kind, start = self.row[-1]
            text = "".join(self.out[start:]).strip().replace("|", "\\|").replace("\n", " ")
            del self.out[start:]
            self.row[-1] = (kind, text)
        elif tag == "tr":
            head = self.row[0][0] == "th"
            self.put(("\n" if head else "") + "\n| " + " | ".join(t for _, t in self.row) + " |")
            if head:
                self.put("\n|" + "---|" * len(self.row))
            self.row = None
        elif tag in ("table", "ul"):
            self.put("\n")

    def handle_data(self, data):
        if self.on:
            self.put(data if self.pre else re.sub(r"\s+", " ", data))


def page():
    m = Markdown()
    m.feed((ROOT / "site/docs/index.html").read_text())
    text = "".join(m.out)
    # spaces at the edges of lines are left over from the HTML, except in code
    parts = re.split(r"(```\n.*?\n```)", text, flags=re.S)
    parts[::2] = [re.sub(r" *\n *", "\n", p) for p in parts[::2]]
    text = re.sub(r"\n{3,}", "\n\n", "".join(parts)).strip() + "\n"
    if text.count("\n## ") < 25 or "reverse_proxy" not in text:
        raise SystemExit("llms.py found too little in the docs")
    return text


def guide(name):
    """Links between the guides become whole addresses."""
    path = ROOT / f"docs/{name}.md"

    def whole(m):
        if "://" in m[1] or m[1].startswith("#"):
            return m[0]
        file, _, part = m[1].partition("#")
        to = (path.parent / file).resolve().relative_to(ROOT).as_posix()
        return f"]({RAW}{to}{'#' + part if part else ''})"

    return re.sub(r"\]\(([^)\s]+)\)", whole, path.read_text())


docs = page()
(ROOT / "site/docs/index.html.md").write_text(docs)
texts = [(ROOT / "site/llms.txt").read_text(), docs, *map(guide, GUIDES)]
full = "\n\n---\n\n".join(t.strip() for t in texts) + "\n"
(ROOT / "site/llms-full.txt").write_text(full)
print(f"{len(docs)} and {len(full)} letters")
