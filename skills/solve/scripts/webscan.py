#!/usr/bin/env python3
"""Static review of an offline website. Parses text only: runs no scripts, follows no external links.

  drax.py web FOLDER [--grep REGEX]

Reports HTML comments, hidden/disabled fields, links (and whether the target exists),
files nothing links to, likely backup/config files, and lines matching --grep.
"""
import argparse, os, re
from html.parser import HTMLParser
from urllib.parse import unquote, urlsplit

BACKUP = re.compile(r"(\.(bak|old|orig|save|swp|tmp|zip|tar|gz|7z|sql|conf|cfg|ini|env|ya?ml|log)$|~$|backup|^\.)", re.I)
TEXT = re.compile(r"\.(html?|css|js|json|txt|md|xml|csv|bak|old|orig|save|conf|cfg|ini|env|ya?ml|log|sql|php)$|~$|^\.", re.I)


class P(HTMLParser):
    def __init__(self):
        super().__init__()
        self.items = []

    def handle_comment(self, data):
        self.items.append(("COMMENT", self.getpos()[0], " ".join(data.split())))

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        for k in ("href", "src", "action", "data-src", "data-href"):
            if a.get(k):
                self.items.append(("LINK", self.getpos()[0], a[k]))
        style = (a.get("style") or "").replace(" ", "").lower()
        if a.get("type") == "hidden" or "hidden" in a or "display:none" in style:
            self.items.append(("HIDDEN", self.getpos()[0], f"<{tag}> " + " ".join(f"{k}={v}" for k, v in attrs)))
        if tag == "meta":
            self.items.append(("META", self.getpos()[0], " ".join(f"{k}={v}" for k, v in attrs)))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("folder")
    a.add_argument("--grep", default=r"receipt|release|flag|backup|secret|todo|build")
    o = a.parse_args()
    root = os.path.realpath(o.folder)
    if not os.path.isdir(root):
        a.error("not a folder")
    files = sorted(os.path.join(d, f) for d, _, fs in os.walk(root) for f in fs)
    linked, rel = set(), lambda p: os.path.relpath(p, root)
    for f in files:
        if not re.search(r"\.html?(\.|$|~)", f, re.I):
            continue
        p = P()
        p.feed(open(f, encoding="utf-8", errors="replace").read())
        for kind, line, text in p.items:
            note = ""
            if kind == "LINK":
                u = urlsplit(text)
                if u.scheme or u.netloc:
                    note = "  (external: not followed)"
                elif u.path:
                    base = root if u.path.startswith("/") else os.path.dirname(f)
                    t = os.path.realpath(os.path.join(base, unquote(u.path).lstrip("/")))
                    if os.path.isdir(t):
                        t = os.path.join(t, "index.html")
                    linked.add(t)
                    note = "" if os.path.exists(t) else "  (TARGET MISSING)"
            print(f"{kind:8} {rel(f)}:{line}  {text}{note}")
    print("\n== Files nothing links to")
    for f in files:
        if f not in linked and os.path.basename(f) != "index.html":
            print("  ", rel(f))
    print("\n== Likely backup / config files")
    for f in files:
        if BACKUP.search(os.path.basename(f)) or BACKUP.search(os.path.dirname(rel(f))):
            print("  ", rel(f), os.path.getsize(f), "bytes")
    print(f"\n== Lines matching /{o.grep}/i")
    rx = re.compile(o.grep, re.I)
    for f in files:
        if TEXT.search(os.path.basename(f)):
            for i, l in enumerate(open(f, encoding="utf-8", errors="replace"), 1):
                if rx.search(l):
                    print(f"   {rel(f)}:{i}: {l.strip()[:200]}")


main()
