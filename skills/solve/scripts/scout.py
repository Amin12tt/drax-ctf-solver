#!/usr/bin/env python3
"""First look at a challenge. Reads files only; runs and extracts nothing.

  drax.py scout FILE_OR_FOLDER [--flag REGEX]

For each file: type, hash, what it looks like, and the next command to try. Then lists possible flags and hashes.
Several possible flags usually means decoys: only the question's conditions tell you which one is right.
"""
import argparse, hashlib, os, re, sys

FLAG = r"[A-Za-z0-9_]{2,15}\{[^{}\s:;\"']{3,100}\}"
FLAG_BINARY = r"(?<![A-Za-z0-9_])[A-Za-z][A-Za-z0-9_]{1,14}\{[A-Za-z0-9_-]{6,100}\}"  # stricter: random bytes often look like flags


def look(p, d):
    low, n = p.lower(), os.path.basename(p).lower()
    head = d[:4096]
    text = b"\0" not in head
    if d[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"): return "packet capture", [f'pcap summary "{p}"', f'pcap http "{p}"', f'pcap dns "{p}"']
    if d[:2] == b"BM" and len(d) > 54: return "BMP image", [f'lsb info "{p}"', f'lsb auto "{p}"']
    if d[:4] == b"PK\x03\x04": return ("Office document", [f'triage "{p}"']) if re.search(r"\.(docx|xlsx|pptx|docm|xlsm)$", n) else ("ZIP archive", [f'intake "{p}"'])
    if d[:2] == b"MZ" or d[:4] == b"\x7fELF": return "program: do not run it", [f'triage "{p}"']
    if d[:5] == b"%PDF-": return "PDF document", [f'triage "{p}"']
    if d[:4] == b"\x89PNG" or d[:3] == b"\xff\xd8\xff" or d[:4] == b"GIF8": return "image", ([f'lsb info "{p}"', f'lsb auto "{p}"'] if d[:4] == b"\x89PNG" else []) + [f'triage "{p}" --strings 40']
    if d[:7] == b"ElfFile": return "Windows event log (not supported here: use Event Viewer)", []
    if d[:15] == b"SQLite format 3": return "SQLite database (open with sqlite3 or DB Browser)", []
    if not text: return "unknown binary", [f'triage "{p}"']
    if re.search(rb"^HTTP/[\d.]+ \d{3}", head, re.M): return "saved HTTP response", [f'http "{p}"']
    if re.search(r"\.html?$", n): return "web page", [f'web "{os.path.dirname(p) or "."}"']
    if re.search(rb"\b[0-9a-fA-F]{64}\b", head) and re.search(r"sum|hash|baseline|sha", n): return "hash baseline", [f'integrity verify "{p}" FOLDER_TO_CHECK']
    if re.search(r"policy|rule", n): return "policy: read it first", []
    if n.endswith(".csv"):
        cols = head.split(b"\n", 1)[0].decode("utf-8-sig", "replace").strip()
        c = [f'csv show "{p}"'] + ([f'timeline "{p}" --tz +00:00 --logins'] if re.search(r"time|date", cols, re.I) and re.search(r"account|user", cols, re.I) else [])
        return f"CSV, columns: {cols[:150]}", c
    if re.search(r"\.log|syslog|access|auth", n): return "log", [f'timeline "{p}" --tz +00:00 --logins']
    if d[:2] == b"#!" or re.search(r"\.(ps1|vbs|bat|cmd|js|sh)$", n): return "script: read it, do not run it", [f'triage "{p}"']
    return "text", []


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("path"); a.add_argument("--flag"); o = a.parse_args()
    if not os.path.exists(o.path): sys.exit(f"{o.path} not found")
    files = [o.path] if os.path.isfile(o.path) else sorted(os.path.join(r, f) for r, _, fs in os.walk(o.path) for f in fs)
    flags, hashes, webs = {}, {}, set()
    for p in files:
        if os.path.islink(p): print(f"\n{p}: link, not followed"); continue
        try:
            size = os.path.getsize(p)
            if size > 300 * 1024 * 1024: print(f"\n{p}: {size} bytes, too large to scan here"); continue
            with open(p, "rb") as f: d = f.read()
        except OSError as e: print(f"\n{p}: {e}"); continue
        kind, cmds = look(p, d)
        print(f"\n{p}  ({size} bytes)\n  sha256 {hashlib.sha256(d).hexdigest()}\n  {kind}")
        for c in cmds:
            if c.startswith("web "):
                if c in webs: continue
                webs.add(c)
            print("  next: drax.py", c)
        if kind == "text" and size <= 1500: print("  | " + d.decode("utf-8", "replace").strip().replace("\n", "\n  | "))
        for m in re.finditer((o.flag or (FLAG_BINARY if b"\0" in d else FLAG)).encode(), d): flags.setdefault(m[0].decode("utf-8", "replace"), f"{p}, byte {m.start()}")
        if d[:4] != b"PK\x03\x04" and len(d) < 5_000_000:
            for m in re.finditer(rb"(?<![0-9A-Za-z])(?:[0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9A-Za-z])", d): hashes.setdefault(m[0].decode(), f"{p}, byte {m.start()}")
    print(f"\n{len(files)} files")
    print(f"\nPossible flags: {len(flags)}" + ("  (more than one: expect decoys)" if len(flags) > 1 else ""))
    for k, v in list(flags.items())[:60]: print(f"  {k}   {v}")
    if hashes:
        print(f"\nPossible hashes: {len(hashes)}  (hashmatch HASH --dates ... or --words ..., or integrity)")
        for k, v in list(hashes.items())[:20]: print(f"  {k}   {v}")


main()
