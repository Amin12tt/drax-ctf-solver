#!/usr/bin/env python3
"""Classical ciphers and XOR. Letters are A=0 to Z=25; other characters are kept and do not use up key letters.

  drax.py cipher vigenere TEXT --key KEY [--encrypt]    decrypt (or encrypt) and check by reversing it
  drax.py cipher crib TEXT [--guess PHRASE ...]         no key: guess the opening words and see if a repeating key appears
  drax.py cipher caesar TEXT                            all 25 shifts
  drax.py cipher atbash TEXT
  drax.py cipher xor HEX [--key TEXT] [--guess TEXT]    no key: try all single bytes; --guess shows the key under known opening text

crib is a known-plaintext attack. If the challenge says to obtain the key from someone,
say openly that you recovered it, and ask whether that is accepted.
"""
import argparse, sys

GUESS = ["THEFLAGIS", "YOURFLAGIS", "FLAGIS", "THESECRETIS", "THESECRETFLAGIS", "THESECRETMESSAGEIS", "THEPASSWORDIS", "THEKEYIS",
         "THEANSWERIS", "THEHIDDENFLAGIS", "CONGRATULATIONS", "WELLDONE", "CONGRATS", "THEHIDDENMESSAGEIS", "BENDERAIALAH", "JAWAPANNYAIALAH"]
az = lambda s: [ord(c) - 65 for c in s.upper() if "A" <= c <= "Z"]
tx = lambda v: "".join(chr(x % 26 + 65) for x in v)


def shift(text, key, sign):
    out, i = [], 0
    for c in text:
        if c.isascii() and c.isalpha():
            b = 65 if c.isupper() else 97
            out.append(chr((ord(c) - b + sign * key[i % len(key)]) % 26 + b)); i += 1
        else: out.append(c)
    return "".join(out)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("mode", choices=["vigenere", "crib", "caesar", "atbash", "xor"]); a.add_argument("text")
    a.add_argument("--key"); a.add_argument("--encrypt", action="store_true"); a.add_argument("--guess", nargs="+")
    o = a.parse_args(); c = az(o.text)
    if o.mode == "xor":
        try: b = bytes.fromhex("".join(o.text.split()).removeprefix("0x"))
        except ValueError: a.error("xor needs the data as hex digits")
        if not b: a.error("no data")
        x = lambda k: bytes(v ^ k[i % len(k)] for i, v in enumerate(b))
        if o.key: r = x(o.key.encode()); print(r.decode("utf-8", "replace")); print("hex:", r.hex())
        elif o.guess:
            for g in o.guess: g = g.encode()[:len(b)]; k = bytes(v ^ y for v, y in zip(b, g)); print(f"{g.decode()!r}: key bytes {k!r}  hex {k.hex()}")
        else:
            good = lambda r: sum(3 if chr(v) in " etaoinshrdlu" else 1 if chr(v).isalnum() and v < 128 else 0 if 32 <= v < 127 or v in (9, 10, 13) else -9 for v in r)
            for k in sorted(range(256), key=lambda k: -good(x(bytes([k]))))[:5]: print(f"key 0x{k:02x}: {x(bytes([k])).decode('latin1')!r}")
        return
    if not c: a.error("no letters A-Z in TEXT")
    if o.mode == "vigenere":
        k = az(o.key or "")
        if not k: a.error("vigenere needs --key with at least one letter")
        s = 1 if o.encrypt else -1; r = shift(o.text, k, s)
        print("input ", o.text); print("key   ", tx(k), "(repeating)"); print("result", r)
        print("reversed again gives the input:", shift(r, k, -s) == o.text)
        print("first letters:", "; ".join(f"{tx([x])}({x}) {'+' if s > 0 else '-'} {tx([y])}({y}) = {tx([x+s*y])}({(x+s*y) % 26})" for x, y in list(zip(c, k * len(c)))[:5]))
        print("If the result is not readable, the key or the cipher is wrong. Do not submit it.")
    elif o.mode == "crib":
        found = 0
        for g in o.guess or GUESS:
            p = az(g)[:len(c)]; ks = [x - y for x, y in zip(c, p)]; ks = [x % 26 for x in ks]
            for L in range(1, len(ks)):
                if all(ks[i] == ks[i % L] for i in range(L, len(ks))):
                    over = len(ks) - L; found += 1
                    print(f"{g}: key {tx(ks[:L])}, {over} repeated letters agree ({'strong' if over >= 4 else 'weak: may be chance'})\n   -> {shift(o.text, ks[:L], -1)}"); break
            else:
                if o.guess: print(f"{g}: key stream {tx(ks)} does not repeat. If it looks like the start of a word, try that word as --key")
        if not found: print("No repeating key found. Try --guess with a phrase that fits the challenge, longer than the key.")
        sys.exit(0 if found else 1)
    elif o.mode == "caesar":
        for n in range(1, 26): print(f"shift -{n:<3}{shift(o.text, [n], -1)}")
    else: print("".join(chr((155 if x.isupper() else 219) - ord(x)) if x.isascii() and x.isalpha() else x for x in o.text))


main()
