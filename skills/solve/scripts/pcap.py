#!/usr/bin/env python3
"""Read a saved packet capture (pcap or pcapng) without Wireshark. Never captures live traffic.

  drax.py pcap summary FILE            packets, protocols, TCP streams
  drax.py pcap http    FILE            each request paired with its response, with packet and stream numbers
  drax.py pcap dns     FILE            DNS questions and answers
  drax.py pcap stream  FILE N          both directions of TCP stream N as text
  drax.py pcap search  FILE TEXT       packets whose data contains TEXT

Packet and stream numbers follow Wireshark's numbering, so findings can be shown there too.
Limits: no TLS decryption, no HTTP/2, no IP fragment reassembly. Use Wireshark for those.
"""
import collections, datetime as dt, gzip, ipaddress, re, struct, sys, zlib


def packets(d):
    """Yield (number, time, linktype, bytes)."""
    if d[:4] == b"\x0a\x0d\x0d\x0a":
        off, n, e, links = 0, 0, "<", []
        while off + 12 <= len(d):
            if d[off:off + 4] == b"\x0a\x0d\x0d\x0a":
                e, links = ("<" if d[off + 8:off + 12] == b"\x4d\x3c\x2b\x1a" else ">"), []
            typ, ln = struct.unpack_from(e + "II", d, off)
            if ln < 12 or off + ln > len(d): print("# capture is cut short", file=sys.stderr); return
            b = d[off + 8:off + ln - 4]
            if typ == 1:
                res, p = 1e-6, 8
                while p + 4 <= len(b):
                    c, l = struct.unpack_from(e + "HH", b, p)
                    if c == 0: break
                    if c == 9: res = 2.0 ** -(b[p + 4] & 127) if b[p + 4] & 128 else 10.0 ** -b[p + 4]
                    p += 4 + (l + 3) // 4 * 4
                links.append((struct.unpack_from(e + "H", b)[0], res))
            elif typ == 6:
                i, hi, lo, cap = struct.unpack_from(e + "IIII", b); n += 1
                yield n, ((hi << 32) | lo) * links[i][1], links[i][0], b[20:20 + cap]
            elif typ == 3:
                n += 1; yield n, 0.0, links[0][0], b[4:4 + struct.unpack_from(e + "I", b)[0]]
            off += ln
        return
    kinds = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6), b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
    if d[:4] not in kinds: sys.exit("Not a pcap or pcapng file: first bytes are " + d[:8].hex(" "))
    if len(d) < 24: sys.exit(f"Damaged capture: only {len(d)} bytes, the header is incomplete")
    e, res = kinds[d[:4]]
    link, off, n = struct.unpack_from(e + "I", d, 20)[0] & 0xFFFF, 24, 0
    while off + 16 <= len(d):
        s, f, cap, _ = struct.unpack_from(e + "IIII", d, off); off += 16; n += 1
        if off + cap > len(d): print(f"# packet {n} is cut short", file=sys.stderr)
        yield n, s + f * res, link, d[off:off + cap]
        off += cap


def layers(link, b):
    """Return (src, dst, protocol, transport bytes) or None."""
    if link == 1:
        t, o = int.from_bytes(b[12:14], "big"), 14
        while t in (0x8100, 0x88A8): t, o = int.from_bytes(b[o + 2:o + 4], "big"), o + 4
    elif link == 113: t, o = int.from_bytes(b[14:16], "big"), 16
    elif link == 276: t, o = int.from_bytes(b[0:2], "big"), 20
    elif link in (0, 108): t, o = (0x800 if b[4:5] and b[4] >> 4 == 4 else 0x86DD), 4
    elif link in (12, 101, 228, 229): t, o = (0x800 if b[:1] and b[0] >> 4 == 4 else 0x86DD), 0
    else: return None
    b = b[o:]
    if t == 0x800 and len(b) >= 20:
        if struct.unpack_from(">H", b, 6)[0] & 0x1FFF: return None
        return str(ipaddress.ip_address(b[12:16])), str(ipaddress.ip_address(b[16:20])), b[9], b[(b[0] & 15) * 4:struct.unpack_from(">H", b, 2)[0] or None]
    if t == 0x86DD and len(b) >= 40:
        nxt, p, end = b[6], 40, 40 + struct.unpack_from(">H", b, 4)[0]
        while nxt in (0, 43, 60) and p + 2 <= len(b): nxt, p = b[p], p + (b[p + 1] + 1) * 8
        return str(ipaddress.ip_address(b[8:24])), str(ipaddress.ip_address(b[24:40])), nxt, b[p:end]


class Stream:
    def __init__(self, n, a, b): self.n, self.ends, self.segs, self.syn = n, (a, b), {a: [], b: []}, None

    def data(self, side):
        """Rebuild one direction. Returns the bytes and [(offset, packet)]; retransmissions are dropped."""
        out, where, nxt, gap = bytearray(), [], None, False
        for seq, num, p in sorted(self.segs[side], key=lambda s: ((s[0] - self.segs[side][0][0] + 2**31) % 2**32, s[1])):
            if nxt is not None:
                skip = (nxt - seq + 2**31) % 2**32 - 2**31
                if skip < 0: gap = True
                if skip >= len(p): continue
                if skip > 0: seq, p = seq + skip, p[skip:]
            where.append((len(out), num)); out += p; nxt = (seq + len(p)) % 2**32
        if gap: print(f"# stream {self.n}: some data from {side[0]}:{side[1]} is missing from the capture", file=sys.stderr)
        return bytes(out), where


def load(path):
    with open(path, "rb") as f: d = f.read()
    info, streams, live = [], [], {}
    for n, t, link, b in packets(d):
        l = layers(link, b); rec = dict(n=n, t=t, raw=b, l=l, proto="other"); info.append(rec)
        if not l: continue
        src, dst, pr, x = l
        if pr == 6 and len(x) >= 20:
            sp, dp, seq, ack, o, fl = struct.unpack_from(">HHIIBB", x)
            a, c, p = (src, sp), (dst, dp), x[(o >> 4) * 4:]
            key = frozenset((a, c)) if a != c else frozenset((a,))
            s = live.get(key)
            if s is None or (fl & 0x12 == 2 and s.syn is not None and (a, seq) != s.syn):
                s = live[key] = Stream(len(streams), a, c); streams.append(s)
            if fl & 0x12 == 2: s.syn = (a, seq)
            if p: s.segs[a].append((seq + (1 if fl & 2 else 0), n, p))
            rec.update(proto="TCP", stream=s.n, sport=sp, dport=dp, data=p)
        elif pr == 17 and len(x) >= 8:
            sp, dp = struct.unpack_from(">HH", x); rec.update(proto="UDP", sport=sp, dport=dp, data=x[8:])
        else: rec.update(proto={1: "ICMP", 58: "ICMPv6"}.get(pr, f"IP protocol {pr}"), data=x)
    return info, streams


def messages(data, where):
    """Split one direction into HTTP messages: (packet, start line, headers, body)."""
    pos, out = 0, []
    while m := re.compile(rb"(?:[A-Z]{3,10} \S+ HTTP/1\.[01]|HTTP/1\.[01] \d{3}[^\r\n]*)\r?\n").search(data, pos):
        end = re.compile(rb"\r?\n\r?\n").search(data, m.end() - 2)
        if not end: break
        head = data[m.end():end.start()].decode("latin1") if end.start() > m.end() else ""
        h = {k.strip().lower(): v.strip() for k, _, v in (x.partition(":") for x in head.splitlines())}
        p, start = end.end(), m[0].decode("latin1").strip()
        if "chunked" in h.get("transfer-encoding", "").lower():
            body = b""
            while c := re.compile(rb"([0-9A-Fa-f]+)[^\r\n]*\r\n").match(data, p):
                n = int(c[1], 16); body += data[c.end():c.end() + n]; p = c.end() + n + 2
                if n == 0: break
        elif h.get("content-length", "").isdigit(): body = data[p:p + int(h["content-length"])]; p += len(body)
        elif start.startswith("HTTP/") and not re.match(r"HTTP/\S+ (1\d\d|204|304)", start): body, p = data[p:], len(data)
        else: body = b""
        try:
            if h.get("content-encoding") == "gzip": body = gzip.decompress(body)
            elif h.get("content-encoding") == "deflate": body = zlib.decompress(body)
        except (OSError, EOFError, zlib.error): pass
        pk = [n for o, n in where if o <= m.start()]
        out.append((pk[-1], start, h, body)); pos = max(p, m.end())
    return out


def name(b, o, depth=0):
    parts, end = [], None
    while depth < 20 and o < len(b):
        n = b[o]
        if n == 0: o += 1; break
        if n & 0xC0 == 0xC0:
            end = end or o + 2; o = int.from_bytes(b[o:o + 2], "big") & 0x3FFF; depth += 1; continue
        parts.append(b[o + 1:o + 1 + n].decode("latin1")); o += n + 1
    return ".".join(parts), end or o


def dns(b):
    _, fl, qd, an = struct.unpack_from(">HHHH", b); o, q, r = 12, [], []
    for _ in range(qd): n, o = name(b, o); q.append(n); o += 4
    for _ in range(an):
        n, o = name(b, o); t, _, _, l = struct.unpack_from(">HHIH", b, o); o += 10; v = b[o:o + l]
        r.append(str(ipaddress.ip_address(v)) if t in (1, 28) else "TXT " + repr(v[1:].decode("latin1")) if t == 16 else name(b, o)[0] if t in (2, 5, 12) else f"type {t}: {v.hex()}")
        o += l
    return ("answer" if fl & 0x8000 else "query"), q, r, fl & 15


show = lambda b, n=None: re.sub(r"[^\x20-\x7e\n\t]", ".", b[:n].decode("latin1").replace("\r\n", "\n"))


def main():
    a = sys.argv[1:]
    if len(a) < 2 or a[0] not in ("summary", "http", "dns", "stream", "search") or (a[0] in ("stream", "search")) != (len(a) == 3): sys.exit(__doc__)
    info, streams = load(a[1])
    if a[0] == "summary":
        ts = [i["t"] for i in info if i["t"]]
        f = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"{len(info)} packets", f"from {f(min(ts))} to {f(max(ts))}" if ts else "")
        for k, n in collections.Counter(i["proto"] for i in info).most_common(): print(f"  {n:6} {k}")
        for (s, d), n in collections.Counter((i["l"][0], i["l"][1]) for i in info if i["l"]).most_common(20): print(f"  {n:6} {s} -> {d}")
        print(f"{len(streams)} TCP streams")
        for s in streams: print(f"  stream {s.n}: {s.ends[0][0]}:{s.ends[0][1]} -> {s.ends[1][0]}:{s.ends[1][1]}  " + " / ".join(f"{sum(len(x[2]) for x in s.segs[e])} bytes" for e in s.ends))
    elif a[0] == "http":
        count = 0
        for s in streams:
            m = {e: messages(*s.data(e)) for e in s.ends}
            for e, o in (s.ends, s.ends[::-1]):
                req = [x for x in m[e] if not x[1].startswith("HTTP/")]
                res = [x for x in m[o] if x[1].startswith("HTTP/") and not x[1].split()[1].startswith("1")]
                for i, r in enumerate(req):
                    count += 1; p = res[i] if i < len(res) else None
                    print(f"stream {s.n} | packet {r[0]} -> {p[0] if p else '-'} | {e[0]}:{e[1]} -> {o[0]}:{o[1]}\n  > {r[1]}" + (f"  Host: {r[2]['host']}" if "host" in r[2] else ""))
                    if r[3]: print("  > body:", show(r[3], 500))
                    print("  <", p[1] if p else "(no response in the capture)")
                    if p and p[3]: print("  < body:", show(p[3], 1000) + (f" ... ({len(p[3])} bytes)" if len(p[3]) > 1000 else ""))
        print(f"({count} requests)")
    elif a[0] == "dns":
        for i in info:
            if i["proto"] == "UDP" and 53 in (i["sport"], i["dport"]):
                try: k, q, r, rc = dns(i["data"])
                except (struct.error, IndexError, ValueError): print(f"packet {i['n']}: unreadable DNS"); continue
                print(f"packet {i['n']} | {i['l'][0]} -> {i['l'][1]} | {k} | {', '.join(q)} | {', '.join(r)}" + (f" | error code {rc}" if rc else ""))
    elif a[0] == "stream":
        if not a[2].isdigit() or int(a[2]) >= len(streams): sys.exit(f"Stream must be 0 to {len(streams)-1}")
        s = streams[int(a[2])]
        for e, o in (s.ends, s.ends[::-1]): b, w = s.data(e); print(f"=== {e[0]}:{e[1]} -> {o[0]}:{o[1]}  {len(b)} bytes, packets {', '.join(str(n) for _, n in w)}\n{show(b)}")
    else:
        hit = 0
        for i in info:
            k = i["raw"].find(a[2].encode())
            if k >= 0: hit += 1; print(f"packet {i['n']} stream {i.get('stream', '-')} {i['l'][0] + ' -> ' + i['l'][1] if i['l'] else ''} | ...{show(i['raw'][max(0, k-40):k+100])!r}")
        print(f"({hit} packets; text split across packets is not found here, use stream)")


main()
