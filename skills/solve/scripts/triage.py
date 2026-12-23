#!/usr/bin/env python3
"""Static triage of supplied files. Files are only read: never run, never extracted.

  drax.py triage PATH [PATH ...] [--json OUT.json] [--strings N]

Reports size, times, hashes, real type, entropy, indicators (URLs, IPs, ...) with byte offsets,
and structure for PE, ELF, ZIP/Office, PDF and scripts.
A NOTE is a reason to look closer. It is not a verdict that a file is malicious.
"""
import argparse, collections, datetime as dt, hashlib, io, json, math, os, re, shutil, stat, subprocess, sys, zipfile

LIMIT = 200 * 1024 * 1024
IOC = {
    "url": rb"(?:https?|ftp)://[^\s\"'<>\x00-\x1f\x7f-\xff]{3,300}",
    "ipv4": rb"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])",
    "email": rb"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,10}",
    "registry": rb"(?:HKEY_[A-Z_]+|HKLM|HKCU)\\[^\s\"'\x00-\x1f\x7f-\xff]{3,200}",
    "unix_path": rb"(?<![\w/:.])/(?:etc|tmp|var|dev/shm|dev/tcp|home|root|usr|opt)/[\w./-]{2,150}",
    "win_path": rb"[A-Za-z]:\\[^\s\"'<>|\x00-\x1f\x7f-\xff]{3,200}",
    "flag_like": rb"[A-Za-z0-9_]{2,12}\{[^{}\s\x00-\x1f\x7f-\xff]{4,80}\}",
}
WORDS = {
    "downloads": rb"\b(?:curl|wget|Invoke-WebRequest|DownloadString|DownloadFile|URLDownloadToFile[AW]?|certutil)\b",
    "runs code": rb"\b(?:eval|exec|os\.system|subprocess|Invoke-Expression|IEX|WScript\.Shell|CreateProcess[AW]?|ShellExecute[AW]?|WinExec)\b",
    "decodes data": rb"\b(?:base64|b64decode|FromBase64String|atob|EncodedCommand)\b",
    "persistence": rb"(?:crontab|/etc/cron|systemctl enable|authorized_keys|CurrentVersion\\Run|schtasks|\.bashrc)",
    "network shell": rb"(?:/dev/tcp/|\bnc -e|\bncat\b|socket\.socket)",
    "injection API": rb"\b(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection)\b",
    "file locking terms": rb"(?i:ransom|your files have been encrypted|vssadmin delete|\.locked\b)",
}
EXT = {  # extension -> text expected in the output of file(1)
    "pdf": "PDF", "png": "PNG", "jpg": "JPEG", "jpeg": "JPEG", "gif": "GIF", "bmp": "bitmap", "zip": "Zip",
    "exe": "PE32", "dll": "PE32", "docx": "Microsoft|Zip|OOXML", "xlsx": "Microsoft|Zip|OOXML", "pptx": "Microsoft|Zip|OOXML",
    "txt": "text|empty", "log": "text|empty", "csv": "text|CSV|empty", "cfg": "text|empty", "conf": "text|empty", "pcap": "capture",
}


MAGIC = [(b"MZ", "PE32 or DOS executable"), (b"\x7fELF", "ELF executable"), (b"PK\x03\x04", "Zip archive (or Office/OOXML document)"), (b"%PDF-", "PDF document"),
         (b"\x89PNG", "PNG image"), (b"\xff\xd8\xff", "JPEG image"), (b"GIF8", "GIF image"), (b"BM", "PC bitmap"), (b"\x1f\x8b", "gzip compressed data"),
         (b"7z\xbc\xaf", "7-zip archive"), (b"Rar!", "RAR archive"), (b"SQLite format 3", "SQLite database"), (b"ElfFile", "Windows event log"),
         (b"\xd4\xc3\xb2\xa1", "pcap capture"), (b"\xa1\xb2\xc3\xd4", "pcap capture"), (b"\x4d\x3c\xb2\xa1", "pcap capture"), (b"\x0a\x0d\x0d\x0a", "pcapng capture")]


def identify(data, path):
    """file(1) when it is installed, otherwise a small signature table (Windows)."""
    if shutil.which("file"):
        return subprocess.run(["file", "-b", "--", path], capture_output=True, text=True, errors="replace", timeout=30).stdout.strip()
    if not data: return "empty"
    for sig, name in MAGIC:
        if data.startswith(sig): return name
    if b"\0" not in data[:4096]:
        try: data[:4096].decode("utf-8"); return "text"
        except UnicodeDecodeError as e:
            if e.start > 4092: return "text"
    return "data (unknown type)"


def entropy(b):
    n = len(b)
    return -sum(c / n * math.log2(c / n) for c in collections.Counter(b).values()) if n else 0.0


def views(data):
    """The raw bytes, plus UTF-16LE text squeezed to ASCII (common in Windows files)."""
    yield "", data, lambda m: m.start()
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){6,}", data):
        base = m.start()
        yield "utf16:", m[0][::2], lambda x, b=base: b + 2 * x.start()


def structure(data, kind, path, notes):
    s = {}
    if data[:2] == b"MZ":
        try:
            import pefile
            pe = pefile.PE(data=data)
            t = pe.FILE_HEADER.TimeDateStamp
            s["pe_timestamp_utc"] = dt.datetime.fromtimestamp(t, dt.timezone.utc).isoformat() + " (can be forged)"
            s["pe_sections"] = [f"{x.Name.rstrip(bytes(1)).decode('latin1')} entropy={x.get_entropy():.2f}" for x in pe.sections]
            s["pe_imports"] = {e.dll.decode("latin1"): [i.name.decode("latin1") for i in e.imports if i.name][:60]
                               for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])}
            if any(x.get_entropy() > 7.2 for x in pe.sections):
                notes.append("PE section entropy above 7.2: may be packed, compressed or encrypted")
        except ImportError:
            s["pe_note"] = "install the Python package pefile for sections and imports"
        except Exception as e:
            s["pe_error"] = f"{type(e).__name__}: {e}"
    elif data[:4] == b"\x7fELF" and shutil.which("readelf"):
        r = subprocess.run(["readelf", "-W", "-h", "-d", "--", path], capture_output=True, text=True, errors="replace", timeout=30)
        s["elf"] = [l.strip() for l in r.stdout.splitlines() if re.search(r"Class:|Type:|Machine:|Entry|NEEDED|RPATH|RUNPATH", l)]
    elif data[:4] == b"PK\x03\x04":
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                info = z.infolist()
            s["zip_members"] = [f"{i.filename} ({i.file_size} bytes{', encrypted' if i.flag_bits & 1 else ''})" for i in info[:200]]
            if any(i.filename.startswith("/") or ".." in i.filename.split("/") for i in info):
                notes.append("archive has unsafe member paths: do not extract")
            if any(i.filename.lower().endswith("vbaproject.bin") for i in info):
                notes.append("Office file contains a VBA macro project")
            if sum(i.file_size for i in info) > 100 * max(len(data), 1):
                notes.append("archive expands more than 100 times: possible zip bomb")
        except Exception as e:
            s["zip_error"] = f"{type(e).__name__}: {e}"
    elif data[:1024].find(b"%PDF-") >= 0:
        n = {k: len(re.findall(rb"/" + k.encode() + rb"(?![A-Za-z])", data)) for k in ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFile")}
        s["pdf_names"] = n
        if any(n.values()):
            notes.append("PDF has active or embedded items: " + ", ".join(k for k, v in n.items() if v))
    if data[:2] == b"#!":
        s["interpreter"] = data.split(b"\n", 1)[0].decode("latin1")
    return s


def triage(path):
    st = os.lstat(path)
    iso = lambda t: dt.datetime.fromtimestamp(t, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    r = {"path": path, "size": st.st_size, "mode": stat.filemode(st.st_mode), "modified_utc": iso(st.st_mtime), "changed_utc": iso(st.st_ctime)}
    if not stat.S_ISREG(st.st_mode):
        return {**r, "skipped": "not a regular file" + (f" (link to {os.readlink(path)})" if stat.S_ISLNK(st.st_mode) else "")}
    if st.st_size > LIMIT:
        return {**r, "skipped": "larger than 200 MiB; hash it with sha256sum"}
    with open(path, "rb") as f:
        data = f.read()
    kind = identify(data, path)
    notes = []
    r.update(sha256=hashlib.sha256(data).hexdigest(), md5=hashlib.md5(data).hexdigest(), type=kind, entropy=round(entropy(data), 2))
    base = os.path.basename(path).lower()
    ext = base.rsplit(".", 1)[-1] if "." in base else ""
    if ext in EXT and not re.search(EXT[ext], kind, re.I):
        notes.append(f"extension .{ext} does not match the detected type")
    if re.search(r"\.(?:pdf|docx?|xlsx?|jpg|png|txt)\.(?:exe|scr|js|vbs|bat|cmd|sh|ps1|lnk)$", base):
        notes.append("double extension: may be disguised as a document")
    if st.st_mode & 0o6000:
        notes.append("setuid or setgid bit is set")
    if os.name != "nt" and st.st_mode & 0o002:
        notes.append("world-writable")
    r["structure"] = structure(data, kind, path, notes)
    found, words = collections.OrderedDict(), {}
    for tag, buf, off in views(data):
        for k, rx in IOC.items():
            for m in re.finditer(rx, buf):
                found.setdefault((k, m[0].decode("latin1")), f"{tag}{off(m)}")
        for k, rx in WORDS.items():
            for m in re.finditer(rx, buf):
                words.setdefault(k, {}).setdefault(m[0].decode("latin1"), f"{tag}{off(m)}")
    r["indicators"] = [{"kind": k, "value": v, "offset": o} for (k, v), o in found.items()]
    r["capability_words"] = words
    for k in words:
        notes.append(f"contains '{k}' wording: " + ", ".join(list(words[k])[:5]))
    r["notes"] = notes
    r["_strings"] = [m[0].decode("latin1") for m in re.finditer(rb"[\x20-\x7e]{6,}", data)]
    return r


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("paths", nargs="+"); a.add_argument("--json"); a.add_argument("--strings", type=int, default=0, metavar="N")
    o = a.parse_args()
    files = []
    for p in o.paths:
        if os.path.isdir(p) and not os.path.islink(p):
            files += sorted(os.path.join(d, f) for d, _, fs in os.walk(p) for f in fs)
        else:
            files.append(p)
    res, failed = [], 0
    for f in files:
        try:
            r = triage(f)
        except Exception as e:
            failed += 1
            r = {"path": f, "error": f"{type(e).__name__}: {e}"}
        text = r.pop("_strings", [])
        res.append(r)
        print("=" * 78)
        for k, v in r.items():
            if k == "indicators":
                print(f"{k}: {len(v)}")
                for i in v[:60]: print(f"    {i['kind']:<10}@{i['offset']:<12}{i['value']}")
                if len(v) > 60: print(f"    ... {len(v)-60} more; use --json for all")
            elif k == "notes":
                for n in v or ["none"]: print("NOTE:", n)
            elif k == "structure":
                for a_, b_ in v.items(): print(f"{a_}: {b_ if not isinstance(b_, (list, dict)) else json.dumps(b_, indent=1)}")
            elif k != "capability_words":
                print(f"{k}: {v}")
        for t in text[:o.strings]: print("   str|", t[:200])
    if o.json:
        with open(o.json, "x") as f: json.dump(res, f, indent=1)
    print("=" * 78 + f"\n{len(files)} files, {failed} errors")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
