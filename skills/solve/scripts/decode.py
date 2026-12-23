#!/usr/bin/env python3
"""Try common ENCODINGS on a string and show the readable results. Not a password or key cracker.

  drax.py decode U1lOVEhFVElD      or      echo TEXT | drax.py decode -
"""
import base64, binascii, re, sys
from urllib.parse import unquote

if len(sys.argv) != 2:
    sys.exit(__doc__)
s = (sys.stdin.read() if sys.argv[1] == "-" else sys.argv[1]).strip()
c = re.sub(r"\s+", "", s)


def show(name, b):
    try:
        t = b.decode("utf-8") if isinstance(b, bytes) else b
    except UnicodeDecodeError:
        return
    if t and t != s and all(ch.isprintable() or ch in "\r\n\t" for ch in t):
        print(f"{name:12} {t}")


def attempt(name, fn):
    try:
        show(name, fn())
    except (ValueError, binascii.Error, OverflowError):
        pass


pad = c + "=" * (-len(c) % 4)
attempt("base64", lambda: base64.b64decode(pad, validate=True))
if re.search("[-_]", c):
    attempt("base64url", lambda: base64.urlsafe_b64decode(pad))
attempt("base32", lambda: base64.b32decode(c.upper() + "=" * (-len(c) % 8)))
attempt("hex", lambda: bytes.fromhex(re.sub(r"0x|\\x|[:,]", "", c)))
if re.fullmatch("[01]+", c) and len(c) % 8 == 0:
    attempt("binary", lambda: bytes(int(c[i:i + 8], 2) for i in range(0, len(c), 8)))
if re.fullmatch(r"\d{1,3}([\s,]+\d{1,3})+", s):
    attempt("decimal", lambda: bytes(map(int, re.split(r"[\s,]+", s))))
attempt("url", lambda: unquote(s, errors="strict"))
if re.fullmatch("[0-9a-fA-F]+", c) and len(c) in (32, 40, 64, 128):
    print(f"note         {len(c)} hex digits: the length of", {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}[len(c)], "- a hash cannot be decoded, only compared")
if re.search("[A-Za-z]", s):
    for k in range(1, 26):
        t = "".join(chr((ord(x) - (b := 65 if x.isupper() else 97) - k) % 26 + b) if x.isascii() and x.isalpha() else x for x in s)
        print(f"shift -{k:<5} {t}" + ("   <- ROT13" if k == 13 else ""))
