#!/usr/bin/env python3
"""Compare an access policy with observed results and list the discrepancies.

  drax.py access policy.csv observed.csv

Read the supplied policy.txt yourself, then transcribe it into policy.csv:
  role,record,action,expected          expected is allow or deny; * matches anything
Transcribe what the simulator/records show into observed.csv:
  user,role,record,action,observed     observed is allow or deny
The most specific policy row wins; anything not covered is treated as deny (least privilege).
"""
import csv, sys

ALLOW = {"allow", "allowed", "permit", "granted", "yes", "true", "200", "success"}
DENY = {"deny", "denied", "forbidden", "no", "false", "401", "403", "blocked"}


def norm(v, where):
    v = v.strip().lower()
    if v in ALLOW:
        return "allow"
    if v in DENY:
        return "deny"
    sys.exit(f"{where}: cannot read '{v}' as allow or deny")


def read(p, need):
    with open(p, newline="", encoding="utf-8-sig") as f:
        r = csv.DictReader(f)
        have = [(k or "").strip().lower() for k in r.fieldnames or []]
        if missing := [k for k in need if k not in have]:
            sys.exit(f"{p}: missing column {', '.join(missing)}. Needed: {', '.join(need)}")
        return [(r.line_num, {k.strip().lower(): (v or "").strip() for k, v in x.items() if k}) for x in r]


if len(sys.argv) != 3:
    sys.exit(__doc__)
policy, bad = read(sys.argv[1], ("role", "record", "action", "expected")), 0
for n, o in read(sys.argv[2], ("role", "record", "action", "observed")):
    best, score = (None, "deny (no rule: default)"), -1
    for pn, p in policy:
        keys = ("role", "record", "action")
        if all(p[k] == "*" or p[k].lower() == o[k].lower() for k in keys):
            s = sum(p[k] != "*" for k in keys)
            if s > score:
                best, score = (pn, norm(p["expected"], f"policy line {pn}")), s
    exp, got = best[1], norm(o["observed"], f"observed line {n}")
    if exp.split()[0] != got:
        bad += 1
        kind = "UNAUTHORIZED ACCESS GRANTED" if got == "allow" else "authorized access refused"
        print(f"observed line {n}: {kind}\n   user={o.get('user')} role={o['role']} record={o['record']} action={o['action']}"
              f"\n   expected={exp} (policy line {best[0]})  observed={got}")
print(f"{bad} discrepancies")
