#!/usr/bin/env python3
"""Find which candidate produces a given hash. For puzzles where a clue narrows the answer to dates or a word list.

  drax.py hashmatch HASH --dates 1900-2030
  drax.py hashmatch HASH --words FILE            one candidate per line
  drax.py hashmatch HASH --try TEXT [TEXT ...]
  options: --prefix S  --suffix S (salt or fixed text)

Tries each candidate exactly, and also with a trailing newline (the usual mistake made with echo).
A hash is not decrypted: a match means this candidate gives this digest.
"""
import argparse, datetime as dt, hashlib, re, sys

ALGO = {32: ["md5", "md4"], 40: ["sha1", "ripemd160"], 56: ["sha224", "sha3_224"], 64: ["sha256", "sha3_256", "blake2s"], 96: ["sha384", "sha3_384"], 128: ["sha512", "sha3_512", "blake2b"]}
FORMS = ["%d%m%Y", "%Y%m%d", "%m%d%Y", "%d/%m/%Y", "%d-%m-%Y", "%d.%m.%Y", "%Y-%m-%d", "%Y/%m/%d", "%m/%d/%Y", "%d%m%y", "%d %B %Y", "%B %d, %Y", "%d%B%Y"]


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("hash"); a.add_argument("--dates"); a.add_argument("--words"); a.add_argument("--try", dest="texts", nargs="+", default=[])
    a.add_argument("--prefix", default=""); a.add_argument("--suffix", default="")
    o = a.parse_args(); h = o.hash.strip().lower()
    if not re.fullmatch("[0-9a-f]+", h) or len(h) not in ALGO: sys.exit(f"{len(h)} characters: not a hex digest of a known length {sorted(ALGO)}")
    algos = []
    for n in ALGO[len(h)]:
        try: hashlib.new(n); algos.append(n)
        except ValueError: print(f"# {n} is not available in this Python", file=sys.stderr)

    def candidates():
        yield from o.texts
        if o.dates:
            m = re.fullmatch(r"(\d{4})-(\d{4})", o.dates)
            if not m or not 1 <= int(m[1]) <= int(m[2]): sys.exit("--dates needs FIRST-LAST, for example 1900-2030")
            d, end = dt.date(int(m[1]), 1, 1), dt.date(int(m[2]), 12, 31)
            while True:
                yield from (d.strftime(f) for f in FORMS)
                if d >= end: break
                d += dt.timedelta(1)
        if o.words:
            with open(o.words, encoding="utf-8-sig", errors="replace") as f: yield from (x.rstrip("\r\n") for x in f)
    n, hits = 0, []
    for c in candidates():
        n += 1
        for end, note in (("", ""), ("\n", " + newline")):
            b = (o.prefix + c + o.suffix + end).encode()
            for g in algos:
                if hashlib.new(g, b).hexdigest() == h and (c, g, note) not in hits:
                    hits.append((c, g, note)); print(f"MATCH  {o.prefix + c + o.suffix!r}{note}  algorithm {g}\n  given      {h}\n  calculated {hashlib.new(g, b).hexdigest()}")
    if not n: sys.exit("Give candidates with --dates, --words or --try")
    print(f"{n} candidates tested, {len(hits)} matches, algorithms: {', '.join(algos)}"); sys.exit(0 if hits else 1)


main()
