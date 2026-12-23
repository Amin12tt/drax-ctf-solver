#!/usr/bin/env python3
"""CSV viewing, filtering and correlation (standard library only; input is never changed).

  drax.py csv show   file.csv [cond ...] [--sort COL] [--cols a,b]
  drax.py csv join   a.csv b.csv --on COL[=COL_IN_B] [cond ...] [--sort COL]
  drax.py csv count  file.csv --by COL
  drax.py csv find   TEXT file.csv [more.csv ...]      search every column of every file

Conditions (all must match):  col=value   col!=value   col~regex
Column names and values ignore case. In a join, columns from B are prefixed "b.".
Output shows the source line number so evidence can be cited. Add --csv for CSV output.
"""
import argparse, collections, csv, re, sys


def read(path):
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        sample = f.read(4096)
        f.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, ",;\t|")
        except csv.Error:
            dialect = csv.excel
        r = csv.DictReader(f, dialect=dialect)
        rows = []
        for row in r:
            row = {(k or "extra").strip(): (v if isinstance(v, str) else str(v or "")).strip() for k, v in row.items()}
            rows.append({"line": str(r.line_num), **row})
    if not rows:
        sys.exit(f"{path}: no data rows")
    return rows


def col(rows, name):
    for k in rows[0]:
        if k.lower() == name.lower():
            return k
    sys.exit(f"No column '{name}'. Columns: {', '.join(rows[0])}")


def apply(rows, conds):
    for c in conds:
        m = re.match(r"([^=!~]+)(!=|=|~)(.*)", c, re.S)
        if not m:
            sys.exit(f"Bad condition '{c}' (use col=value, col!=value or col~regex)")
        k, op, v = col(rows, m[1].strip()) if rows else "", m[2], m[3]
        if op == "~":
            rows = [r for r in rows if re.search(v, r.get(k, ""), re.I)]
        else:
            rows = [r for r in rows if (r.get(k, "").lower() == v.lower()) == (op == "=")]
        if not rows:
            break
    return rows


def out(rows, as_csv, cols=None):
    if not rows:
        print("(no matching rows)")
        return
    keys = [col(rows, c) for c in cols.split(",")] if cols else list(rows[0])
    if as_csv:
        w = csv.DictWriter(sys.stdout, keys, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        w.writerows(rows)
        return
    wid = {k: max(len(k), *(len(r.get(k, "")) for r in rows)) for k in keys}
    print("  ".join(k.ljust(wid[k]) for k in keys))
    print("  ".join("-" * wid[k] for k in keys))
    for r in rows:
        print("  ".join(r.get(k, "").ljust(wid[k]) for k in keys))
    print(f"({len(rows)} rows)")


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("mode", choices=["show", "join", "count", "find"])
    a.add_argument("args", nargs="+")
    a.add_argument("--on")
    a.add_argument("--by")
    a.add_argument("--sort")
    a.add_argument("--cols")
    a.add_argument("--csv", action="store_true")
    o = a.parse_intermixed_args()
    if o.mode == "find":
        hit = 0
        for p in o.args[1:]:
            for r in read(p):
                where = [k for k, v in r.items() if k != "line" and o.args[0].lower() in v.lower()]
                if where:
                    hit += 1
                    print(f"{p}:{r['line']} [{','.join(where)}] " + " | ".join(f"{k}={v}" for k, v in r.items() if k != "line"))
        print(f"({hit} rows)")
        return
    rows = read(o.args[0])
    if o.mode == "count":
        if not o.by:
            a.error("count needs --by COL")
        k = col(rows, o.by)
        for v, n in collections.Counter(r[k] for r in rows).most_common():
            print(f"{n:6} {v}")
        return
    conds = o.args[1:]
    if o.mode == "join":
        if not o.on or len(o.args) < 2:
            a.error("join needs two files and --on COL[=COL_IN_B]")
        b, conds = read(o.args[1]), o.args[2:]
        ka, _, kb = o.on.partition("=")
        ka, kb = col(rows, ka), col(b, kb or ka)
        index = collections.defaultdict(list)
        for r in b:
            index[r[kb].lower()].append(r)
        rows = [{**r, **{"b." + k: v for k, v in m.items()}} for r in rows if r[ka] for m in index[r[ka].lower()]]
    if rows:
        rows = apply(rows, conds)
    if o.sort and rows:
        k = col(rows, o.sort)
        rows.sort(key=lambda r: (0, float(r[k]), "") if re.fullmatch(r"-?\d+(\.\d+)?", r[k]) else (1, 0.0, r[k]))
    out(rows, o.csv, o.cols)


main()
