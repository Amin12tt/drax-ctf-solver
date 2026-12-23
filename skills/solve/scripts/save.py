#!/usr/bin/env python3
"""Run a command, show its output, and keep the exact output as evidence.

  drax.py save LABEL -- COMMAND [ARGS ...]        e.g.  drax.py save q4_http -- python drax.py pcap http file.pcap

Writes ./drax_output/TIME_LABEL.txt and adds its SHA-256 to ./drax_output/SHA256SUMS.
The command line is saved too, so never put a password in it.
"""
import datetime as dt, hashlib, pathlib, re, subprocess, sys

a = sys.argv[1:]
if len(a) < 3 or a[1] != "--" or not re.fullmatch(r"[A-Za-z0-9_-]+", a[0]): sys.exit(__doc__)
d = pathlib.Path("drax_output"); d.mkdir(exist_ok=True); now = dt.datetime.now(dt.timezone.utc)
try: r = subprocess.run(a[2:], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
except OSError as e: sys.exit(f"Could not start the command: {e}")
f = d / f"{now:%Y%m%dT%H%M%S}_{now.microsecond:06}_{a[0]}.txt"
f.write_bytes(f"command: {subprocess.list2cmdline(a[2:])}\nutc: {now:%Y-%m-%dT%H:%M:%SZ}\nfolder: {pathlib.Path.cwd()}\n---\n".encode() + r.stdout + f"\n--- exit_code: {r.returncode}\n".encode())
with open(d / "SHA256SUMS", "a", encoding="utf-8", newline="\n") as s: s.write(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n")
sys.stdout.buffer.write(r.stdout); sys.stdout.flush(); print(f"[saved] {f}", file=sys.stderr); sys.exit(r.returncode)
