#!/usr/bin/env python3
"""Review a saved HTTP response (for example the output of curl -si). Sends nothing.

  drax.py http RESPONSE.txt [--https]     add --https if the URL was https

Each line quotes what was seen. A missing header is a hardening gap, not proof of an exploitable fault.
"""
import re, sys

args = [a for a in sys.argv[1:] if a != "--https"]
if len(args) != 1: sys.exit(__doc__)
https, raw = "--https" in sys.argv, open(args[0], encoding="utf-8", errors="replace", newline="").read().replace("\r\n", "\n")
blocks = list(re.finditer(r"^HTTP/[\d.]+ (\d{3})[^\n]*\n((?:[^\n:]+:[^\n]*\n)*)", raw, re.M))
if not blocks: sys.exit("No HTTP response found")
for b in blocks:
    h = [(k.strip().lower(), v.strip()) for k, v in (l.split(":", 1) for l in b[2].splitlines())]
    get = lambda n: next((v for k, v in h if k == n), None)
    end = min([x.start() for x in blocks if x.start() > b.start()] + [len(raw)])
    body = raw[b.end():end]
    print("==", b[0].splitlines()[0], "| Location: " + get("location") if get("location") else "")
    if b[1] == "401": print("AUTH      not authenticated; scheme:", get("www-authenticate"))
    if b[1] == "403": print("AUTH      refused: authorization rule or file permission; the server error log says which")
    if (get("www-authenticate") or "").lower().startswith("basic") and not https: print("WEAK      Basic authentication over HTTP exposes the password on the network")
    for n in ("server", "x-powered-by", "x-aspnet-version", "via"):
        if get(n): print(f"EXPOSES   {n}: {get(n)}" + ("  (version shown)" if re.search(r"\d", get(n)) else ""))
    if re.search(r"<title>\s*Index of /|Directory listing for", body, re.I): print("EXPOSES   directory listing is enabled")
    for c in re.findall(r"<!--.*?-->", body, re.S): print("COMMENT  ", " ".join(c.split())[:200])
    for k, v in h:
        if k != "set-cookie": continue
        at = [x.strip().lower() for x in v.split(";")[1:]]
        miss = [n for n in ("httponly", "secure") if n not in at] + ([] if any(x.startswith("samesite=") for x in at) else ["samesite"])
        print(f"COOKIE    {v.split('=')[0]}: " + ("missing " + ", ".join(miss) if miss else "HttpOnly, Secure and SameSite are set"))
        if "samesite=none" in at and "secure" not in at: print("WEAK      SameSite=None without Secure; browsers reject it")
    if get("access-control-allow-origin") == "*": print("NOTE      any website may read this response (Access-Control-Allow-Origin: *)")
    csp = get("content-security-policy") or ""
    need = {"content-security-policy": csp, "x-content-type-options": get("x-content-type-options"),
            "x-frame-options or CSP frame-ancestors": get("x-frame-options") or "frame-ancestors" in csp, "referrer-policy": get("referrer-policy")}
    if https: need["strict-transport-security"] = get("strict-transport-security")
    gaps = [k for k, v in need.items() if not v]
    print("MISSING  ", "; ".join(gaps) if gaps else "none of the checked headers")
