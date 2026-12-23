#!/usr/bin/env python3
"""Check files against SHA-256 baselines, or compare two text files.

  drax.py integrity verify BASELINE FOLDER    baseline may be sha256sum output, CSV, or any text with "hash ... filename"
  drax.py integrity diff   REFERENCE OBSERVED

Any algorithm other than SHA-256 is ignored. Files are only read.
"""
import difflib, hashlib, os, re, sys


def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def verify(baseline, folder):
    files = {os.path.relpath(os.path.join(d, f), folder).replace(os.sep, "/"): os.path.join(d, f)
             for d, _, fs in os.walk(folder) for f in fs}
    seen, bad = set(), 0
    for n, line in enumerate(open(baseline, encoding="utf-8-sig", errors="replace"), 1):
        m = re.search(r"\b[0-9a-fA-F]{64}\b", line)
        if not m:
            continue
        rest = (line[:m.start()] + " " + line[m.end():]).replace("\\", "/")
        names = [t.lstrip("*").removeprefix("./") for t in re.split(r"[\s,;|()=\"']+", rest) if t]
        edge = r"[\s,;|()=\"'*/]"
        cand = [f for f in files if re.search(rf"(?:^|{edge}){re.escape(f)}(?:$|{edge})", rest)]
        cand = sorted(cand, key=len)[-1:]  # the most specific path; works with spaces and with a longer path in the baseline
        if not cand:  # the baseline has a shorter path than the folder: accept it only if one file fits
            cand = [f for f in files if any(f.endswith("/" + t) for t in names)]
            if len(cand) > 1:
                print(f"AMBIGUOUS line {n}: fits {', '.join(cand)}. Check a more specific folder.")
                bad += 1
                continue
        if not cand:
            print(f"MISSING   line {n}: {line.strip()}")
            bad += 1
        for f in cand:
            seen.add(f)
            got = sha(files[f])
            ok = got == m[0].lower()
            bad += not ok
            print(f"{'OK       ' if ok else 'MODIFIED '} {f}")
            if not ok:
                print(f"            expected {m[0].lower()}\n            observed {got}")
    if not seen and not bad:
        sys.exit("No SHA-256 values found in the baseline file")
    for f in sorted(set(files) - seen):
        if os.path.realpath(files[f]) != os.path.realpath(baseline):
            print(f"UNLISTED  {f}  {sha(files[f])}")
    return bad


if len(sys.argv) != 4 or sys.argv[1] not in ("verify", "diff"):
    sys.exit(__doc__)
if sys.argv[1] == "verify":
    sys.exit(1 if verify(sys.argv[2], sys.argv[3]) else 0)
a, b = (open(p, encoding="utf-8", errors="replace").read().splitlines() for p in sys.argv[2:])
print("\n".join(difflib.unified_diff(a, b, sys.argv[2], sys.argv[3], lineterm="", n=1)) or "identical text")
