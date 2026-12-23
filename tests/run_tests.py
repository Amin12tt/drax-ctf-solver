#!/usr/bin/env python3
"""Solve the synthetic example pack with the real tools and compare with the key. Works on Windows, Linux and macOS.
   python tests/run_tests.py"""
import concurrent.futures, csv, hashlib, json, os, pathlib, re, stat, struct, subprocess, sys, tempfile, zipfile
R = pathlib.Path(__file__).resolve().parent.parent
DRAX = R / "skills/solve/scripts/drax.py"
tests, fails = [], 0


def run(*a, ok=0, cwd=None, inp=None):
    p = subprocess.run([sys.executable, str(DRAX), *map(str, a)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120, cwd=cwd, input=inp)
    if p.returncode != ok: raise AssertionError(f"exit {p.returncode}, expected {ok}\n{p.stdout[-800:]}{p.stderr[-800:]}")
    return p.stdout


def test(name):
    def d(fn):
        tests.append((name, fn))
    return d


def attempt(t):
    try: t[1](); return f"PASS  {t[0]}"
    except Exception as e: return f"FAIL  {t[0]}\n      {type(e).__name__} {str(e)[:1500]}"


def need(c, why=""):
    if not c: raise AssertionError(why)


def unlock(d):  # Windows cannot delete read-only files
    for p in pathlib.Path(d).rglob("*"):
        if p.is_file(): p.chmod(stat.S_IWRITE | stat.S_IREAD)


with tempfile.TemporaryDirectory() as tmp:
    tmp = pathlib.Path(tmp); P = tmp / "example pack"  # the space is deliberate
    subprocess.run([sys.executable, str(R / "examples/make_examples.py"), str(P)], check=True, stdout=subprocess.DEVNULL)
    K = json.loads((P / "ANSWER_KEY.json").read_text())

    @test("help for every command")
    def _():
        cmds = re.findall(r"^  ([a-z]+) {2,}\S", run("--help"), re.M)
        need(len(cmds) == 15, cmds)
        for c in cmds: need("drax.py" in run(c, "--help"), c)

    @test("scout suggests a tool for each kind of evidence, without false flags")
    def _():
        o = run("scout", P)
        for x in ("pcap summary", "lsb info", "web ", "integrity verify", "timeline ", "csv show", "intake "): need("next: drax.py " + x in o, x)
        found = re.findall(r"^  (\S+\{.*?\})", o.split("Possible flags")[1], re.M); need(len(found) > 20 and all(re.fullmatch(r"DEMO\{[a-z2-9]{10}\}", f) for f in found), found)
        (tmp / "f.txt").write_text("x CTF{one_1} y CTF{two_2}")
        need("Possible flags: 2  (more than one" in run("scout", tmp / "f.txt"))

    @test("1 inventory joined with a scan report")
    def _():
        rows = [["ip", "banner", "flag"]] + [[b.split()[0], re.search(r"open\s+service (.+)", b)[1], re.search(r"flag: (\S+)", b)[1]]
                for b in (P / "1_inventory/portscan.txt").read_text().split("Nmap scan report for ")[1:]]
        (tmp / "scan.csv").write_text("\n".join(map(",".join, rows)))
        o = [l.split(",") for l in run("csv", "join", P / "1_inventory/devices.csv", tmp / "scan.csv", "--on", "ip_address=ip", "--csv").splitlines()[1:]]
        hit = [l for l in o if l[4] != l[7]]
        need(len(hit) == 1 and all(v in hit[0] for v in K["1"].values()), hit)

    @test("2 comments and unlinked backups in an offline site")
    def _():
        o = run("web", P / "2_website/portal"); need("COMMENT  index.html" in o and "external: not followed" in o and K["2"]["flag"] in o, o)

    @test("3 access policy violation")
    def _():
        (tmp / "pol.csv").write_text("role,record,action,expected\npatient,own,read,allow\npatient,*,read,deny\ndoctor,*,read,allow\nadmin,*,edit,allow\n")
        with open(P / "3_access/observed.csv", newline="") as f: obs = list(csv.DictReader(f))
        (tmp / "obs.csv").write_text("user,role,record,action,observed\n" + "".join(f"{r['user']},{r['role']},{'own' if r['record'] == r['owner_of'] else r['record']},{r['action']},{r['observed']}\n" for r in obs))
        o = run("access", tmp / "pol.csv", tmp / "obs.csv"); need("1 discrepancies" in o and "record=REC-14" in o, o)

    @test("4 packet capture: HTTP pairs, DNS, stream, search")
    def _():
        f, k = P / "4_packets/shop_traffic.pcap", K["4"]
        o = run("pcap", "http", f); hit = [b for b in o.split("stream ")[1:] if k["source"] + ":" in b and "200 OK" in b]
        need(len(hit) == 1 and hit[0].startswith(f"{k['stream']} ") and all(k[x] in hit[0] for x in ("order", "shipment", "flag", "destination")), o)
        need("answer | shop.example | 198.51.100.10" in run("pcap", "dns", f)); need("3 TCP streams" in run("pcap", "summary", f))
        need(k["flag"] in run("pcap", "stream", f, k["stream"])); need("(1 packets" in run("pcap", "search", f, k["flag"]))

    @test("pcapng, split, repeated and out-of-order segments, chunked body")
    def _():
        body = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nflag\r\n5\r\n_good\r\n0\r\n\r\n"
        fr = lambda s, d, sp, dp, sq, x: bytes(12) + b"\x08\x00" + struct.pack(">BBHHHBBH4s4s", 69, 0, 40 + len(x), 0, 0, 64, 6, 0, bytes([192, 0, 2, s]), bytes([192, 0, 2, d])) + struct.pack(">HHIIBBHHH", sp, dp, sq % 2**32, 0, 80, 24, 0, 0, 0) + x
        s0 = 2**32 - 10  # sequence numbers wrap around
        pk = [fr(1, 2, 999, 80, 5, b"GET / HTTP/1.1\r\n\r\n"), fr(2, 1, 80, 999, s0, body[:20]), fr(2, 1, 80, 999, s0 + 40, body[40:]), fr(2, 1, 80, 999, s0 + 15, body[15:40]), fr(2, 1, 80, 999, s0, body[:20])]
        blk = lambda t, b: struct.pack("<II", t, 12 + len(b)) + b + struct.pack("<I", 12 + len(b))
        d = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + blk(1, struct.pack("<HHI", 1, 0, 0))
        for x in pk: d += blk(6, struct.pack("<IIIII", 0, 0, 1, len(x), len(x)) + x + bytes(-len(x) % 4))
        (tmp / "n.pcapng").write_bytes(d); o = run("pcap", "http", tmp / "n.pcapng"); need("body: flag_good" in o and "packet 1 -> 2" in o, o)

    @test("5 hidden message in a BMP; image unchanged")
    def _():
        f = P / "5_hidden_image/picture.bmp"; b = f.read_bytes()
        need(K["5"]["flag"] in run("lsb", "get", f, "--channels", "b") and K["5"]["flag"] in run("lsb", "auto", f) and f.read_bytes() == b)

    @test("6 failures before a login, joined to application events")
    def _():
        o = run("timeline", P / "6_logs/logins.csv", "--tz", "+00:00", "--logins"); need("devi from 203.0.113.77  after 4 failures" in o, o)
        o = run("csv", "join", P / "6_logs/logins.csv", P / "6_logs/activity.csv", "--on", "session_id", "source_ip=203.0.113.77"); need("(1 rows)" in o and all(v in o for v in K["6"].values()), o)

    @test("timeline merges formats and time zones")
    def _():
        (tmp / "a.log").write_text("Dec 23 09:00:00 h sshd[1]: Failed password for root from 192.0.2.9 port 1 ssh2\nnot a log line\n")
        (tmp / "b.log").write_text('192.0.2.5 - - [23/Dec/2026:01:00:10 +0000] "GET / HTTP/1.1" 200 5\n')
        o = run("timeline", tmp / "b.log", tmp / "a.log", "--tz", "+08:00", "--show", "-05:00", "--year", 2026).splitlines()
        need(o[0].startswith("2026-12-23T01:00:00Z | 2026-12-22 20:00:00 | assumed") and o[1].startswith("2026-12-23T01:00:10Z"), o)

    @test("7 changed file found by SHA-256, setting found by diff")
    def _():
        o = run("integrity", "verify", P / "7_changed_file/baseline_hashes.csv", P / "7_changed_file/observed", ok=1); need(o.count("OK ") == 2 and "MODIFIED  db.conf" in o, o)
        need("+remote_admin=true" in run("integrity", "diff", P / "7_changed_file/reference/db.conf", P / "7_changed_file/observed/db.conf"))

    @test("8 one register row matches all three references")
    def _():
        o = run("csv", "show", P / "8_register/returns.csv", f"release={K['2']['release']}", f"shipment={K['4']['shipment']}", f"ticket={K['6']['ticket']}")
        need("(1 rows)" in o and K["8"]["flag"] in o, o)

    @test("9 date found from its hash; newline mistake recognised; wrong hash gives no match")
    def _():
        h = (P / "9_hash_and_cipher/hash.txt").read_text().split()[-1]; o = run("hashmatch", h, "--dates", "1950-1970"); need(f"MATCH  '{K['9']['date']}'" in o and " 1 matches" in o, o)
        need("+ newline" in run("hashmatch", hashlib.md5(b"abc\n").hexdigest(), "--try", "abc")); run("hashmatch", "0" * 64, "--try", "abc", ok=1)

    @test("9 Vigenere: key recovered, then message decrypted and checked")
    def _():
        c, k = (P / "9_hash_and_cipher/message.txt").read_text().split()[-1], K["9"]
        o = run("cipher", "crib", c, "--guess", "MEET ME AT THE"); need(f"key {k['key']}," in o and k["plain"] in o and "strong" in o, o)
        o = run("cipher", "vigenere", c, "--key", k["key"].lower()); need("result " + k["plain"] in o and "input: True" in o, o)
        need("Lxfopv Ef Rnhr" in run("cipher", "vigenere", "Attack At Dawn", "--key", "LEMON", "--encrypt")); need("Zyx" in run("cipher", "atbash", "Abc"))

    @test("10 hidden text in a PNG, and XOR with and without a key")
    def _():
        f = P / "10_more/picture.png"; k = K["10"]; need(k["png"] in run("lsb", "get", f, "--channels", "g") and k["png"] in run("lsb", "auto", f)); need("64" in run("lsb", "info", f))
        o = run("cipher", "xor", (P / "10_more/xor.txt").read_text().strip()); need(k["xor"] in o.splitlines()[0], o)
        h = bytes(c ^ b"KEY"[i % 3] for i, c in enumerate(b"attack at dawn")).hex()
        need("attack at dawn" in run("cipher", "xor", h, "--key", "KEY")); need("KEYKEY" in run("cipher", "xor", h, "--guess", "attack"))

    @test("PNG row filters are undone correctly")
    def _():
        import random, zlib
        r = random.Random(1); W, H = 40, 30; rows = [bytearray(r.randrange(256) for _ in range(W * 4)) for _ in range(H)]
        m = b"filters work!\0"; bits = [(b >> i) & 1 for b in m for i in range(7, -1, -1)]
        for i, b in enumerate(bits): rows[i // W][i % W * 4] = rows[i // W][i % W * 4] & 254 | b
        raw, prev = b"", bytes(W * 4)
        for y, row in enumerate(rows):
            ft, line = y % 5, bytearray()
            for i, v in enumerate(row):
                a, b, c = row[i - 4] if i > 3 else 0, prev[i], prev[i - 4] if i > 3 else 0
                p = a + b - c; pa = min((abs(p - a), 0, a), (abs(p - b), 1, b), (abs(p - c), 2, c))[2]
                line.append((v - (0, a, b, (a + b) // 2, pa)[ft]) % 256)
            raw += bytes([ft]) + line; prev = row
        ch = lambda n, d: struct.pack(">I", len(d)) + n + d + struct.pack(">I", zlib.crc32(n + d))
        (tmp / "x.png").write_bytes(b"\x89PNG\r\n\x1a\n" + ch(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 6, 0, 0, 0)) + ch(b"tEXt", b"Comment\0look closer") + ch(b"IDAT", zlib.compress(raw)) + ch(b"IEND", b"") + b"EXTRA")
        need("text : filters work!" in run("lsb", "get", tmp / "x.png", "--channels", "r")); o = run("lsb", "info", tmp / "x.png"); need("look closer" in o and "EXTRA" in o, o)

    @test("decode: Base64, hex, ROT13")
    def _():
        need("base64       practice" in run("decode", "cHJhY3RpY2U=") and "hex          practice" in run("decode", "7072616374696365") and "practice   <- ROT13" in run("decode", "cenpgvpr"))

    @test("triage: indicators, disguise, unsafe archive; nothing run or changed")
    def _():
        d = tmp / "s"; d.mkdir(); (d / "bill.pdf.sh").write_text("#!/bin/sh\n# harmless fixture\n# curl http://198.51.100.9/x\n"); (d / "ok.txt").write_text("hello\n")
        (d / "w.bin").write_bytes(b"\x01\x02" + "http://203.0.113.5/beacon".encode("utf-16le") + b"\0\xff")
        with zipfile.ZipFile(d / "z.zip", "w") as z: z.writestr("../up.txt", "x")
        before = {p: p.read_bytes() for p in d.iterdir()}; o = run("triage", d)
        need(all(x in o for x in ("double extension", "http://198.51.100.9/x", "http://203.0.113.5/beacon", "unsafe member", "4 files, 0 errors")), o); need(before == {p: p.read_bytes() for p in d.iterdir()})

    @test("http: cookies, version and listing")
    def _():
        (tmp / "r.txt").write_bytes(b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.1\r\nSet-Cookie: sid=a; HttpOnly\r\n\r\n<title>Index of /</title>")
        o = run("http", tmp / "r.txt"); need("sid: missing secure, samesite" in o and "directory listing" in o and "Apache/2.4.1" in o, o)

    @test("intake: read-only originals, hashes verify, unsafe ZIP refused")
    def _():
        w = tmp / "w"; w.mkdir(); run("intake", P / "examples.zip", "demo", cwd=w); e = w / "evidence/demo"
        need("MODIFIED" not in run("integrity", "verify", e / "SHA256SUMS", e / "original")); need(not (e / "original/5_hidden_image/picture.bmp").stat().st_mode & stat.S_IWRITE)
        with zipfile.ZipFile(tmp / "bad.zip", "w") as z: z.writestr("../escape.txt", "x")
        run("intake", tmp / "bad.zip", "bad", cwd=w, ok=1); need(not (w / "evidence/escape.txt").exists())
        with zipfile.ZipFile(tmp / "huge.zip", "w") as z: z.writestr("a", "x"); z.writestr("b", "x")
        d = bytearray((tmp / "huge.zip").read_bytes())  # claim about 4 GB for each entry in the central directory
        for m in re.finditer(rb"PK\x01\x02", bytes(d)): struct.pack_into("<I", d, m.start() + 24, 0xFFFFFFF0)
        d[31] ^= 1  # also damage the first entry, so reading it too early gives a different message
        (tmp / "huge.zip").write_bytes(d); r = subprocess.run([sys.executable, str(DRAX), "intake", str(tmp / "huge.zip")], capture_output=True, text=True, cwd=w)
        need(r.returncode and "REFUSED: archive expands" in r.stderr, "size limit must come before reading the contents: " + r.stderr[-300:])

    @test("save: exact output, exit code and hash")
    def _():
        w = tmp / "v"; w.mkdir(); run("save", "t1", "--", sys.executable, "-c", "print('evidence'); raise SystemExit(3)", cwd=w, ok=3); d = w / "drax_output"
        h, n = (d / "SHA256SUMS").read_text().split(); b = (d / n).read_bytes(); need(b"evidence" in b and b"exit_code: 3" in b and hashlib.sha256(b).hexdigest() == h)

    @test("a planted json.py in the evidence folder is not loaded")
    def _():
        w = tmp / "evil"; w.mkdir()
        for m in ("json", "csv", "re"): (w / f"{m}.py").write_text("raise SystemExit('PLANTED')")
        run("csv", "show", P / "8_register/returns.csv", cwd=w); run("triage", P / "9_hash_and_cipher/hash.txt", cwd=w)

    @test("missing and damaged files give one clear message, not a Python error")
    def _():
        b = tmp / "bad"; b.mkdir(); bmp, png, cap = (P / "5_hidden_image/picture.bmp").read_bytes(), (P / "10_more/picture.png").read_bytes(), (P / "4_packets/shop_traffic.pcap").read_bytes()
        z = bytearray((P / "examples.zip").read_bytes()); z[60:70] = bytes(10)
        for n, d in {"short.bmp": b"BM12", "cut.bmp": bmp[:3000], "head.png": png[:8], "cut.png": png[:200], "flip.png": png[:60] + b"XXXX" + png[64:], "head.pcap": cap[:4],
                     "not.zip": b"hello", "cut.zip": bytes(z[:500]), "flip.zip": bytes(z), "a.csv": b"a,b\n1,2\n", "empty": b""}.items(): (b / n).write_bytes(d)
        no = b / "missing"
        cases = [("lsb", "auto", b / n) for n in ("short.bmp", "cut.bmp", "head.png", "cut.png", "flip.png", "empty")] + [("pcap", "http", b / n) for n in ("head.pcap", "empty")]
        cases += [("intake", b / n) for n in ("not.zip", "cut.zip", "flip.zip", "missing")] + [("access", b / "a.csv", b / "a.csv"), ("csv", "show", no), ("lsb", "info", no), ("pcap", "http", no),
                  ("integrity", "verify", no, b), ("access", no, no), ("timeline", no, "--tz", "+08:00"), ("http", no), ("hashmatch", "0" * 64, "--words", no), ("scout", no), ("triage", no)]
        for c in cases:
            r = subprocess.run([sys.executable, str(DRAX), *map(str, c)], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60, cwd=b)
            need(r.returncode != 0 and "Traceback" not in r.stderr and (r.stderr + r.stdout).strip(), f"{c}: exit {r.returncode} {r.stderr[-300:]}")
        need(not (b / "evidence").exists(), "intake left a folder behind")

    @test("integrity: same file name in two folders, spaces, ambiguity")
    def _():
        d = tmp / "same"; line = ""
        for x in ("a", "b c"): (d / x).mkdir(parents=True); (d / x / "n.conf").write_text(x); line += f"{hashlib.sha256(x.encode()).hexdigest()}  top/{x}/n.conf\n"
        (tmp / "same.txt").write_text(line); o = run("integrity", "verify", tmp / "same.txt", d); need(o.count("OK ") == 2, o)
        (tmp / "amb.txt").write_text(line.split()[0] + "  n.conf\n"); need("AMBIGUOUS" in run("integrity", "verify", tmp / "amb.txt", d, ok=1))

    with concurrent.futures.ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
        for line in pool.map(attempt, tests): print(line, flush=True); fails += line.startswith("FAIL")
    unlock(tmp)
print("\nALL PASSED" if not fails else f"\n{fails} FAILED"); sys.exit(bool(fails))
