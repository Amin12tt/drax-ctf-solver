#!/usr/bin/env python3
"""BMP and PNG structure viewer and LSB extractor. Reads the image only; never modifies it.

  drax.py lsb info  IMAGE
  drax.py lsb get   IMAGE --channels rgb --scan top --bit 0 --pack msb [--start N] [--step N] [--length BYTES] [--out FILE]
  drax.py lsb auto  IMAGE            try the common combinations, show the readable ones

FOLLOW THE RECOVERED NOTE FIRST: map its words to the options.
  channels : order/subset of r,g,b (e.g. b, rg, bgr). BMP stores pixels as B,G,R.
  scan     : top = visual top-left first; file = file order (usually bottom row first);
             col = column by column from top-left
  (PNG has no bottom-up order: top and file are the same.)
  bit      : 0 = least significant bit
  pack     : msb = first bit read is the high bit of each character; lsb = the low bit
  start    : pixels to skip first;  step : use every Nth pixel
"""
import argparse, itertools, struct, sys, zlib


def png(d):
    """Decode an 8-bit RGB or RGBA PNG to rows of pixels."""
    off, idat, notes, end, w = 8, b"", [], None, None
    while off + 8 <= len(d):
        n, typ = struct.unpack_from(">I4s", d, off)
        c = d[off + 8:off + 8 + n]; off += n + 12
        if typ == b"IHDR" and len(c) == 13: w, h, depth, color, _, _, lace = struct.unpack(">IIBBBBB", c)
        elif typ == b"IDAT": idat += c
        elif typ in (b"tEXt", b"iTXt", b"zTXt"): notes.append(f"{typ.decode()}: {c[:300]!r}")
        elif typ == b"IEND": end = off; break
    if not w or not h: sys.exit("Damaged PNG: no valid image header")
    m = dict(format="PNG", width=w, height=h, bit_depth=depth, color_type=color, interlaced=lace, text_chunks=notes or "none", after_end=repr(d[end:end + 120]) if end and end < len(d) else "none")
    if depth != 8 or color not in (2, 6) or lace: return d, m
    b, rows = (3 if color == 2 else 4), []; prev = bytearray(w * b)
    try: raw = zlib.decompressobj().decompress(idat)
    except zlib.error as e: return d, {**m, "damaged": f"pixel data cannot be read: {e}"}
    if len(raw) < h * (w * b + 1): return d, {**m, "damaged": f"pixel data is incomplete: {len(raw)} of {h * (w * b + 1)} bytes"}
    for y in range(h):
        p = y * (w * b + 1); ft, row = raw[p], bytearray(raw[p + 1:p + 1 + w * b])
        for i in range(len(row)):
            l, u, ul = (row[i - b], prev[i], prev[i - b]) if i >= b else (0, prev[i], 0)
            if ft == 1: v = l
            elif ft == 2: v = u
            elif ft == 3: v = (l + u) // 2
            elif ft == 4:
                q = l + u - ul; x, z, t = abs(q - l), abs(q - u), abs(q - ul)
                v = l if x <= z and x <= t else u if z <= t else ul
            else: break
            row[i] = (row[i] + v) & 255
        rows.append(row); prev = row
    return d, {**m, "_rows": rows, "_step": b}


def load(path):
    with open(path, "rb") as f: d = f.read()
    if d[:8] == b"\x89PNG\r\n\x1a\n": return png(d)
    if d[:2] != b"BM":
        sys.exit("Not a BMP or PNG: first bytes are " + d[:8].hex(" "))
    if len(d) < 34: sys.exit(f"Damaged BMP: only {len(d)} bytes, the header is incomplete")
    size, _, _, off, hdr, w, h, planes, bpp, comp = struct.unpack("<IHHIIiiHHI", d[2:34])
    return d, dict(declared_size=size, actual_size=len(d), pixel_offset=off, header_size=hdr,
                   width=w, height=h, bits_per_pixel=bpp, compression=comp)


def pixels(d, m, scan):
    if m.get("format") == "PNG":
        if "damaged" in m: sys.exit("Damaged PNG: " + m["damaged"])
        if "_rows" not in m: sys.exit("Only 8-bit, non-interlaced RGB or RGBA PNG is supported. Convert it with Pillow, or use zsteg.")
        r, b, w, h = m["_rows"], m["_step"], m["width"], m["height"]
        if scan == "col": return (r[y][x * b:x * b + 3] for x in range(w) for y in range(h))
        return (r[y][x * b:x * b + 3] for y in range(h) for x in range(w))
    bpp, w, h = m["bits_per_pixel"], m["width"], abs(m["height"])
    if bpp not in (24, 32) or m["compression"] not in (0, 3):
        sys.exit(f"Only uncompressed 24/32-bit BMP supported (this is {bpp}-bit, compression {m['compression']})")
    n, stride = bpp // 8, ((w * bpp + 31) // 32) * 4
    if m["pixel_offset"] + stride * h > len(d):
        sys.exit("Pixel data is shorter than the header claims (truncated or altered header)")
    bottom_up = m["height"] > 0

    def px(x, y):  # y counted from the visual top
        o = m["pixel_offset"] + ((h - 1 - y) if bottom_up else y) * stride + x * n
        return d[o + 2], d[o + 1], d[o]
    if scan == "col":
        return (px(x, y) for x in range(w) for y in range(h))
    rows = range(h) if scan == "top" or not bottom_up else range(h - 1, -1, -1)
    return (px(x, y) for y in rows for x in range(w))


def extract(d, m, channels, scan, bit, pack, start=0, step=1, length=4096):
    idx = ["rgb".index(c) for c in channels]
    out, cur, k = bytearray(), 0, 0
    for p in itertools.islice(pixels(d, m, scan), start, None, step):
        for i in idx:
            b = (p[i] >> bit) & 1
            cur |= b << ((7 - k) if pack == "msb" else k)
            k += 1
            if k == 8:
                out.append(cur)
                cur = k = 0
                if len(out) >= length:
                    return bytes(out)
    return bytes(out)


def printable_run(b):
    n = 0
    for c in b:
        if 32 <= c < 127 or c in (9, 10, 13):
            n += 1
        else:
            break
    return n


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("mode", choices=["info", "get", "auto"])
    a.add_argument("image")
    a.add_argument("--channels", default="rgb")
    a.add_argument("--scan", choices=["top", "file", "col"], default="top")
    a.add_argument("--bit", type=int, choices=range(8), default=0)
    a.add_argument("--pack", choices=["msb", "lsb"], default="msb")
    a.add_argument("--start", type=int, default=0)
    a.add_argument("--step", type=int, default=1)
    a.add_argument("--length", type=int, default=4096)
    a.add_argument("--out")
    o = a.parse_args()
    if not o.channels or set(o.channels) - set("rgb"):
        a.error("--channels may only contain r, g, b")
    if o.start < 0 or o.step < 1:
        a.error("--start must be >= 0 and --step >= 1")
    d, m = load(o.image)
    if o.mode == "info":
        for k, v in m.items():
            if k[0] != "_": print(f"{k:15} {v}")
        if m.get("format") == "PNG": return
        stride = ((m["width"] * m["bits_per_pixel"] + 31) // 32) * 4
        end = m["pixel_offset"] + stride * abs(m["height"])
        print(f"{'row_order':15} {'bottom-up' if m['height'] > 0 else 'top-down'}")
        print(f"{'pixel_data_end':15} {end}")
        gap = d[14 + m["header_size"]:m["pixel_offset"]]
        if gap:
            print(f"{'header_gap':15} {len(gap)} bytes before pixels (palette or hidden data): {gap[:48]!r}")
        if len(d) > end:
            print(f"{'TRAILING DATA':15} {len(d)-end} bytes after pixels: {d[end:end+120]!r}")
        return
    if o.mode == "get":
        r = extract(d, m, o.channels, o.scan, o.bit, o.pack, o.start, o.step, o.length)
        if o.out:
            with open(o.out, "xb") as f:
                f.write(r)
            print(f"wrote {len(r)} bytes to {o.out}")
        else:
            n = printable_run(r)
            print("text :", r[:n].decode("ascii") if n else "(first byte is not printable)")
            print("hex  :", r[:32].hex(" "))
        return
    hits = []
    chans = ["rgb", "bgr", "r", "g", "b", "rg", "gb", "rb", "gr", "bg", "br"]
    for c, s, b, p in itertools.product(chans, ["top", "file", "col"], [0, 1], ["msb", "lsb"]):
        r = extract(d, m, c, s, b, p, o.start, o.step, 600)
        for skip in (0, 1, 2, 4):  # allow for a length prefix
            n = printable_run(r[skip:])
            if n >= 8:
                hits.append((n, f"--channels {c} --scan {s} --bit {b} --pack {p}", skip, r[skip:skip + n]))
                break
    def score(h):  # varied, word-like text first; smooth images give long repetitive noise
        t = h[3][:80]
        return len(set(t)) * sum(chr(c).isalnum() or c == 32 for c in t) / len(t)
    for n, opt, skip, t in sorted(hits, key=score, reverse=True)[:12]:
        print(f"[{n} chars, after {skip} prefix bytes] {opt} --start {o.start} --step {o.step}\n    {t.decode('ascii')!r}")
    if not hits:
        print("No readable text with common settings. Re-read the note for start/step/channel hints.")


main()
