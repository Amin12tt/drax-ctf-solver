#!/usr/bin/env python3
"""Build made-up example challenges, one per question type.

  make_examples.py [OUTPUT_FOLDER]      default: ./my_examples   (refuses to overwrite)

Answers are kept apart in ANSWER_KEY.json: solve first, then check.
"""
import csv, hashlib, json, random, struct, sys, zipfile
from pathlib import Path

out = Path(sys.argv[1] if len(sys.argv) > 1 else "my_examples")
if out.exists():
    sys.exit(f"{out} already exists; not overwriting")
rnd = random.Random(2026)
R = lambda q: "DEMO{" + "".join(rnd.choices("abcdefghjkmnpqrstuvwxyz23456789", k=10)) + "}"
key = {"NOTICE": "MADE-UP EXAMPLES. Solve first, then compare."}


def w(rel, text):
    p = out / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8", newline="\n")
    return p


def wcsv(rel, head, rows):
    p = out / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "w", newline="", encoding="utf-8") as f:
        c = csv.writer(f, lineterminator="\n")
        c.writerow(head)
        c.writerows(rows)


# Q1: the target is the only host whose recorded banner disagrees with the inventory
assets, scan, tgt = [], ["# SYNTHETIC recorded scan report (documentation addresses, never scan these)"], 7
for i in range(12):
    ip, aid, r = f"192.0.2.{20+i}", f"DEV-{1040+i*3}", R("1_inventory")
    svc = ["Apache httpd 2.4.58", "OpenSSH 9.6", "nginx 1.24.0"][i % 3]
    assets.append([aid, ip, f"sensor-{i:02}", svc])
    seen = "OldUpdater 1.2" if i == tgt else svc
    scan += [f"\nNmap scan report for {ip}", "Host is up (recorded).", "PORT     STATE SERVICE VERSION",
             f"{[80,22,8080][i%3]}/tcp  open  service {seen}", f"| flag: {r}"]
    if i == tgt:
        key["1"] = {"device_id": aid, "ip": ip, "flag": r}
rnd.shuffle(assets)
wcsv("1_inventory/devices.csv", ["device_id", "ip_address", "hostname", "expected_service"], assets)
w("1_inventory/portscan.txt", "\n".join(scan) + "\n")
w("1_inventory/brief.txt", "Find the device whose recorded service does not match the list. Give device ID, IP and flag.\n")

# Q2
rel_id, r2 = "REL-7F31", R("2_website")
w("2_website/portal/index.html", '<!doctype html><html><head><meta name="generator" content="ShopPages"></head><body>\n<h1>Harbour Bookshop</h1>\n'
  '<a href="pages/about.html">About</a> <a href="https://example.invalid/">External</a>\n<!-- TODO: remove old copy under archive/ before release -->\n</body></html>\n')
w("2_website/portal/pages/about.html", '<html><body><a href="../index.html">Home</a><input type="hidden" name="build" value="current"></body></html>\n')
w("2_website/portal/config/site.conf", f"active_release={rel_id}\ntheme=blue\n")
w("2_website/portal/archive/release_old.bak", f"release=REL-1A02\nflag={R('Q2')}\nstatus=superseded\n")
w("2_website/portal/archive/release_current.bak", f"release={rel_id}\nflag={r2}\nstatus=active\n")
key["2"] = {"release": rel_id, "flag": r2}

# Q3
w("3_access/policy.txt", "SYNTHETIC POLICY\n1. Patients may read only their own record.\n2. Doctors may read every record.\n3. Only admins may edit records.\n")
r3 = R("3_access")
wcsv("3_access/observed.csv", ["user", "role", "owner_of", "record", "action", "observed", "flag"], [
    ["mira", "patient", "REC-11", "REC-11", "read", "allow", R("3_access")], ["mira", "patient", "REC-11", "REC-12", "read", "deny", R("3_access")],
    ["tan", "patient", "REC-12", "REC-14", "read", "allow", r3], ["dr_lee", "doctor", "", "REC-14", "read", "allow", R("3_access")],
    ["dr_lee", "doctor", "", "REC-14", "edit", "deny", R("3_access")], ["root_admin", "admin", "", "REC-11", "edit", "allow", R("3_access")]])
key["3"] = {"user": "tan", "role": "patient", "record": "REC-14", "flag": r3}

# Q4
pk, t, server = [], 1766400000.0, "198.51.100.10"
ip4 = lambda a: bytes(map(int, a.split(".")))


def add(src, dst, proto, body):
    """Ethernet + IPv4 around a TCP or UDP body. Checksums are left at zero."""
    global t
    t += 0.013
    pk.append((t, bytes.fromhex("0200000000020200000000010800") + struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(body), 0, 0, 64, proto, 0, ip4(src), ip4(dst)) + body))


def http(client, port, req, resp):
    tcp = lambda sp, dp, seq, ack, fl, data=b"": struct.pack(">HHIIBBHHH", sp, dp, seq, ack, 0x50, fl, 8192, 0, 0) + data
    A = lambda fl, sq, ak, d=b"": add(client, server, 6, tcp(port, 80, sq, ak, fl, d))
    B = lambda fl, sq, ak, d=b"": add(server, client, 6, tcp(80, port, sq, ak, fl, d))
    c, s = 1000, 5000
    A(2, c, 0); B(18, s, c + 1); A(16, c + 1, s + 1)
    A(24, c + 1, s + 1, req); c += 1 + len(req)
    B(24, s + 1, c, resp); s += 1 + len(resp)
    A(17, c, s); B(17, s, c + 1); A(16, c + 1, s + 1)


def order(client, port, job, code, body):
    b = json.dumps(body).encode()
    http(client, port, f"POST /api/order HTTP/1.1\r\nHost: shop.example\r\nContent-Length: {len(job)+6}\r\n\r\norder={job}".encode(),
         f"HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {len(b)}\r\n\r\n".encode() + b)


cl, r4 = "192.0.2.45", R("4_packets")
q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x04shop\x07example\0" + struct.pack(">HH", 1, 1)
r = struct.pack(">HHHHHH", 7, 0x8180, 1, 1, 0, 0) + q[12:] + struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + ip4(server)
add(cl, "198.51.100.53", 17, struct.pack(">HHHH", 5353, 53, 8 + len(q), 0) + q)
add("198.51.100.53", cl, 17, struct.pack(">HHHH", 53, 5353, 8 + len(r), 0) + r)
order("192.0.2.46", 40001, "ORD-300", "200 OK", {"status": "complete", "order": "ORD-300", "shipment": "SHP-1111", "flag": R("4_packets")})
order(cl, 40002, "ORD-301", "403 Forbidden", {"status": "denied", "order": "ORD-301"})
order(cl, 40003, "ORD-302", "200 OK", {"status": "complete", "order": "ORD-302", "shipment": "SHP-9042", "flag": r4})
(out / "4_packets").mkdir()
with open(out / "4_packets/shop_traffic.pcap", "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for when, b in pk:
        f.write(struct.pack("<IIII", int(when), int(when % 1 * 1e6), len(b), len(b)) + b)
w("4_packets/brief.txt", f"SYNTHETIC. Your assigned client is {cl}. Find its successful order.\n")
key["4"] = {"source": cl, "destination": server, "order": "ORD-302", "shipment": "SHP-9042", "flag": r4, "stream": 2}

# Q5: 24-bit bottom-up gradient; message in blue-channel LSB, visual top-left first
W, H, r5 = 97, 64, R("5_hidden_image")
msg = f"SYNTHETIC MESSAGE flag={r5}\0".encode()
bits = [(b >> i) & 1 for b in msg for i in range(7, -1, -1)]
rows = []
for y in range(H):
    row = bytearray()
    for x in range(W):
        b, i = (x + y) % 256, y * W + x
        if i < len(bits):
            b = (b & 254) | bits[i]
        row += bytes((b, y * 3 % 256, x * 2 % 256))
    rows.append(bytes(row) + b"\0" * (-len(row) % 4))
px = b"".join(reversed(rows))
(out / "5_hidden_image").mkdir()
(out / "5_hidden_image/picture.bmp").write_bytes(b"BM" + struct.pack("<IHHI", 54 + len(px), 0, 0, 54) +
                                     struct.pack("<IiiHHIIiiII", 40, W, H, 1, 24, 0, len(px), 2835, 2835, 0, 0) + px)
w("5_hidden_image/note.txt", "SYNTHETIC NOTE: begin where you begin reading a page. Only blue tells the truth, and only in its smallest bit.\n")
key["5"] = {"flag": r5}

# Q6
auth, app, inc, r6 = [], [], "TKT-5520", R("6_logs")
for i in range(30):
    u, s = ["aida", "ben", "chong", "devi"][i % 4], f"SES-{700+i}"
    auth.append([f"2026-12-01T08:{i:02}:00Z", u, f"192.0.2.{60+i%4}", s, "login_success"])
    app.append([f"2026-12-01T08:{i:02}:30Z", s, "view_dashboard", "", R("6_logs")])
for i in range(4):
    auth.append([f"2026-12-01T09:1{i}:00Z", "devi", "203.0.113.77", "", "login_failure"])
auth.append(["2026-12-01T09:14:00Z", "devi", "203.0.113.77", "SES-900", "login_success"])
app.append(["2026-12-01T09:15:10Z", "SES-900", "download_customers", inc, r6])
app.append(["2026-12-01T09:16:00Z", "SES-705", "download_customers", "TKT-5519", R("6_logs")])
rnd.shuffle(auth); rnd.shuffle(app)
wcsv("6_logs/logins.csv", ["timestamp", "account", "source_ip", "session_id", "event"], auth)
wcsv("6_logs/activity.csv", ["timestamp", "session_id", "action", "ticket", "flag"], app)
key["6"] = {"account": "devi", "source": "203.0.113.77", "session": "SES-900", "ticket": inc, "flag": r6}

# Q7
r7, base = R("7_changed_file"), []
for n in ("web.conf", "db.conf", "mail.conf"):
    good = f"# {n} SYNTHETIC\nflag={r7 if n == 'db.conf' else R('Q7')}\nremote_admin=false\ntls_required=true\n"
    w(f"7_changed_file/reference/{n}", good)
    w(f"7_changed_file/observed/{n}", good.replace("remote_admin=false", "remote_admin=true") if n == "db.conf" else good)
    base.append([n, "sha256", hashlib.sha256(good.encode()).hexdigest()])
wcsv("7_changed_file/baseline_hashes.csv", ["file", "algorithm", "hash"], base)
w("7_changed_file/security_policy.txt", "SYNTHETIC. remote_admin must be false. tls_required must be true.\n")
key["7"] = {"file": "db.conf", "setting": "remote_admin", "flag": r7}

# Q8: decoys match two of the three references
r8 = R("8_register")
reg = [["RET-01", rel_id, "SHP-9042", "TKT-5519", R("8_register")], ["RET-02", rel_id, "SHP-1111", inc, R("8_register")],
       ["RET-03", "REL-1A02", "SHP-9042", inc, R("8_register")], ["RET-04", rel_id, "SHP-9042", inc, r8]]
wcsv("8_register/returns.csv", ["return_id", "release", "shipment", "ticket", "flag"], reg)
key["8"] = {"return_id": "RET-04", "flag": r8}

# Q9: a date hash, and a Vigenere message whose key must be found
day = "20071969"
w("9_hash_and_cipher/hash.txt", "SYNTHETIC. The day people first landed on the Moon, written DDMMYYYY, has this SHA-256:\n" + hashlib.sha256(day.encode()).hexdigest() + "\n")
plain, k = "MEETMEATTHEOLDLIGHTHOUSEATNOON", "COMPASS"
w("9_hash_and_cipher/message.txt", "SYNTHETIC. Vigenere, key not given. The sender always starts with MEET ME AT THE:\n" + "".join(chr((ord(c) + ord(k[i % len(k)]) - 130) % 26 + 65) for i, c in enumerate(plain)) + "\n")
key["9"] = {"date": day, "key": k, "plain": plain}

# 10: the same trick in a PNG (green channel), and text XORed with one byte
import zlib
msg = ("png says " + R("10") + "\0").encode(); bits = [(b >> i) & 1 for b in msg for i in range(7, -1, -1)]
raw = b"".join(b"\0" + bytes(v for x in range(64) for v in (x * 4, ((x + y) * 2 & 254) | (bits[y * 64 + x] if y * 64 + x < len(bits) else 0), y * 4)) for y in range(48))
chunk = lambda n, d: struct.pack(">I", len(d)) + n + d + struct.pack(">I", zlib.crc32(n + d))
(out / "10_more").mkdir()
(out / "10_more/picture.png").write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 48, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))
secret = "the xor message is " + R("10")
w("10_more/xor.txt", bytes(c ^ 0x5A for c in secret.encode()).hex() + "\n")
key["10"] = {"png": msg[:-1].decode(), "xor": secret}

w("QUESTIONS.md", """# Example questions (made up)

1. **Inventory.** One device in `devices.csv` runs a different service in `portscan.txt`. Which one? Give the device ID, IP address and flag.
2. **Website.** The shop left an old backup online. Which backup belongs to the active release, and what is its flag?
3. **Access.** Compare `observed.csv` with `policy.txt`. Who read a record they should not have? Give the record and flag.
4. **Packets.** Your client is named in `brief.txt`. Give the server, order number, shipment and flag of its successful order.
5. **Hidden image.** Use `note.txt` to recover the hidden flag.
6. **Logs.** One account logged in after repeated failures and downloaded customer data. Give the account, source address, session, ticket and flag.
7. **Changed file.** Which file no longer matches its hash, which setting changed, and what is its flag?
8. **Register.** One return matches the release from 2, the shipment from 4 and the ticket from 6. What is its flag?
9. **Hash and cipher.** Find the date behind the hash. Then read the message without being given the key.
10. **More.** Find the text hidden in the PNG, and read the XOR text.
""")

w("ANSWER_KEY.json", json.dumps(key, indent=1) + "\n")
with zipfile.ZipFile(out / "examples.zip", "w", zipfile.ZIP_DEFLATED) as z:
    for p in sorted(out.rglob("*")):
        if p.is_file() and p.parent != out:
            z.write(p, p.relative_to(out))
print("Examples written to", out)
