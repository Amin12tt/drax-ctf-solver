#!/usr/bin/env python3
"""Merge several logs into one timeline in UTC and one local time. Files are only read.

  drax.py timeline --tz +08:00 [--year 2026] LOG [LOG@-05:00 ...] [--grep REGEX] [--from T] [--to T] [--logins] [--csv]

Formats: syslog/auth.log, ISO 8601 (journalctl -o short-iso), Apache/Nginx access and error logs, CSV with a time column.
--show sets the local time column (default: same as --tz).
--tz applies to entries with no timezone of their own (shown as "assumed"). FILE@+08:00 overrides it for one file.
--from/--to take UTC, for example 2026-12-23T01:00:00.
--logins lists failures before each successful login, per account and source address.
"""
import argparse, collections, csv, datetime as dt, re, sys

UTC = dt.timezone.utc
ISO = r"\d{4}-\d\d-\d\d[T ]\d\d:\d\d(?::\d\d(?:[.,]\d+)?)?(?: ?(?:Z|[+-]\d\d:?\d\d))?"


def zone(s):
    if s in ("UTC", "Z"): return UTC
    m = re.fullmatch(r"([+-])(\d\d):?(\d\d)", s)
    if not m: sys.exit(f"Bad timezone '{s}': use +08:00")
    d = dt.timedelta(hours=int(m[2]), minutes=int(m[3]))
    return dt.timezone(-d if m[1] == "-" else d)


def stamp(line, year):
    if m := re.match(rf"\[?({ISO})", line):
        t = re.sub(r" (?=[+-]\d\d:?\d\d$)", "", m[1].replace(",", "."))
        return dt.datetime.fromisoformat(t)
    if m := re.search(r"\[(\d\d/\w{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4})\]", line):
        return dt.datetime.strptime(m[1], "%d/%b/%Y:%H:%M:%S %z")
    if m := re.match(r"(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d)", line):
        return dt.datetime.strptime(m[1], "%Y/%m/%d %H:%M:%S")
    if m := re.match(r"\[\w{3} (\w{3} +\d+ \d\d:\d\d:\d\d)(?:\.\d+)? (\d{4})\]", line):
        return dt.datetime.strptime(f"{m[1]} {m[2]}", "%b %d %H:%M:%S %Y")
    if m := re.match(r"(?:<\d+>)?(\w{3} +\d+ \d\d:\d\d:\d\d) ", line):
        return dt.datetime.strptime(f"{m[1]} {year}", "%b %d %H:%M:%S %Y")


def login(text, row):
    """Return (outcome, account, source, count) for a login event, or None."""
    if row:
        low = {k.lower(): v for k, v in row.items() if k}
        pick = lambda *n: next((low[k] for k in n if low.get(k)), "")
        out = pick("outcome", "result", "status", "event").upper()
        who, src = pick("account", "user", "username"), pick("source_ip", "src_ip", "ip", "source")
        if who and src and re.search(r"FAIL|DENIED|INVALID", out): return "FAIL", who, src, 1
        if who and src and re.search(r"SUCC|ACCEPT|^OK$", out): return "OK", who, src, 1
        return None
    n = int(m[1]) if (m := re.search(r"message repeated (\d+) times", text)) else 1
    if m := re.search(r"Failed \S+ for (?:invalid user )?(.*?) from (\S+) port", text): return "FAIL", m[1], m[2], n
    if m := re.search(r"Accepted \S+ for (\S+) from (\S+) port", text): return "OK", m[1], m[2], n


def load(spec, tz, year):
    path, _, z = spec.rpartition("@")
    if path and re.fullmatch(r"[+-]\d\d:?\d\d|UTC|Z", z): tz = zone(z)
    else: path = spec
    ev, bad = [], []
    with open(path, encoding="utf-8-sig", errors="replace", newline="") as f:
        lines = f.read().splitlines()
    rows, head = None, next(csv.reader(lines[:1]), []) if lines else []
    col = next((c for c in head if re.fullmatch(r"(?i)time|timestamp|date|datetime|utc|time_utc|@timestamp", c.strip())), None)
    if col:
        r = csv.DictReader(lines); rows = [(r.line_num, x) for x in r]
    for n, item in rows if col else enumerate(lines, 1):
        text = ", ".join(f"{k}={v}" for k, v in item.items() if k != col) if col else item
        if not text.strip(): continue
        try: t = stamp((item[col] or "") if col else item, year)
        except ValueError: t = None
        if t is None: bad.append((n, text)); continue
        assumed = t.tzinfo is None
        ev.append(((t.replace(tzinfo=tz) if assumed else t).astimezone(UTC), assumed, path, n, text, login(text, item if col else None)))
    return ev, bad


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("logs", nargs="+"); a.add_argument("--tz", required=True); a.add_argument("--year", type=int, default=dt.date.today().year)
    a.add_argument("--show"); a.add_argument("--grep"); a.add_argument("--from", dest="lo"); a.add_argument("--to", dest="hi")
    a.add_argument("--logins", action="store_true"); a.add_argument("--csv", action="store_true")
    # argparse would read "-05:00" as an option, so join it to --tz first
    argv, i = [], 0
    while i < len(sys.argv) - 1:
        i += 1
        if sys.argv[i] in ("--tz", "--show") and i + 1 < len(sys.argv): argv.append(sys.argv[i] + "=" + sys.argv[i + 1]); i += 1
        else: argv.append(sys.argv[i])
    o = a.parse_args(argv)
    tz, LOCAL, ev = zone(o.tz), zone(o.show or o.tz), []
    for s in o.logs:
        e, bad = load(s, tz, o.year); ev += e
        print(f"# {s}: {len(e)} events, {len(bad)} lines without a readable time" + (f" (first: line {bad[0][0]})" if bad else ""), file=sys.stderr)
    ev.sort(key=lambda x: (x[0], x[2], x[3]))
    lim = lambda s: dt.datetime.fromisoformat(s).replace(tzinfo=UTC)
    if o.lo: ev = [e for e in ev if e[0] >= lim(o.lo)]
    if o.hi: ev = [e for e in ev if e[0] <= lim(o.hi)]
    if o.logins:
        fails = collections.defaultdict(list)
        for t, _, p, n, _, l in ev:
            if not l: continue
            k = l[1:3]
            if l[0] == "FAIL": fails[k] += [(t, p, n)] * l[3]; continue
            f = fails.pop(k, [])
            print(f"{t:%Y-%m-%dT%H:%M:%SZ}  OK    {k[0]} from {k[1]}  after {len(f)} failures  {p}:{n}" + (f"  (failures: lines {', '.join(dict.fromkeys(str(x[2]) for x in f))})" if f else ""))
        for k, f in sorted(fails.items(), key=lambda x: -len(x[1])):
            print(f"{f[-1][0]:%Y-%m-%dT%H:%M:%SZ}  NEVER {k[0]} from {k[1]}  {len(f)} failures, no success  last {f[-1][1]}:{f[-1][2]}")
        return
    if o.grep: ev = [e for e in ev if re.search(o.grep, e[4], re.I)]
    w = csv.writer(sys.stdout)
    if o.csv: w.writerow(["utc", "local", "timezone", "source", "line", "event"])
    for t, assumed, p, n, text, _ in ev:
        q = "assumed" if assumed else "in log"
        if o.csv: w.writerow([f"{t:%Y-%m-%dT%H:%M:%SZ}", f"{t.astimezone(LOCAL):%Y-%m-%d %H:%M:%S}", q, p, n, text])
        else: print(f"{t:%Y-%m-%dT%H:%M:%SZ} | {t.astimezone(LOCAL):%Y-%m-%d %H:%M:%S} | {q:<7} | {p}:{n} | {text}")


main()
