#!/usr/bin/env python3
"""Take in an evidence ZIP safely. Nothing inside is executed.

  drax.py intake EVIDENCE.zip [NAME]

- refuses entries that would escape the folder, symlinks, and unreasonably large archives
- extracts to ./evidence/NAME/original (in the current folder) (made read-only) and writes a SHA-256 manifest
- makes an editable copy in evidence/NAME/working
Refuses to overwrite an existing NAME.
"""
import hashlib, os, re, shutil, stat, sys, zipfile, zlib
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

LIMIT = 5 * 1024 ** 3
if len(sys.argv) not in (2, 3):
    sys.exit(__doc__)
src = Path(sys.argv[1]).resolve()
name = sys.argv[2] if len(sys.argv) == 3 else re.sub(r"[^A-Za-z0-9._-]+", "_", src.stem)
if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name):
    sys.exit("NAME may only contain letters, digits, dot, dash, underscore")
dest = Path.cwd() / "evidence" / name
if dest.exists():
    sys.exit(f"{dest} already exists; not overwriting")


def sha(p):
    with open(p, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


try:
    archive = zipfile.ZipFile(src)
except zipfile.BadZipFile as e:
    sys.exit(f"{src} is not a readable ZIP file, or it is damaged: {e}")
with archive as z:
    infos = z.infolist()
    for i in infos:
        p = PurePosixPath(i.filename.replace("\\", "/"))
        if p.is_absolute() or ".." in p.parts or re.match(r"[A-Za-z]:", i.filename):
            sys.exit(f"REFUSED: unsafe path in archive: {i.filename!r}")
        if stat.S_ISLNK(i.external_attr >> 16):
            sys.exit(f"REFUSED: symlink in archive: {i.filename!r}")
        if i.flag_bits & 1:
            sys.exit("Archive is password protected. Extract it with: 7z x FILE.zip (use only a password you were given)")
    total = sum(i.file_size for i in infos)
    if total > LIMIT or total > shutil.disk_usage(Path.cwd()).free:
        sys.exit(f"REFUSED: archive expands to {total} bytes")
    try: damaged = z.testzip()  # reads everything, so only after the checks above
    except (zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError) as e: sys.exit(f"{src} is damaged or uses an unsupported format: {e}")
    if damaged: sys.exit(f"{src} is damaged: {damaged!r} fails its checksum")
    orig = dest / "original"
    orig.mkdir(parents=True)
    z.extractall(orig)
shutil.copytree(orig, dest / "working")
lines = []
for f in sorted(p for p in orig.rglob("*") if p.is_file()):
    lines.append(f"{sha(f)}  original/{f.relative_to(orig).as_posix()}")
    f.chmod(0o444)
(dest / "SHA256SUMS").write_text("\n".join(lines) + "\n")
(dest / "INTAKE.txt").write_text(f"source: {src}\nsource_sha256: {sha(src)}\ntaken_in: {datetime.now(timezone.utc).isoformat()}\nfiles: {len(lines)}\n")
print("\n".join(lines))
print(f"\nOriginals (read-only): {orig}\nWork on the copy:      {dest/'working'}\nRe-verify any time:    drax.py integrity verify {dest / 'SHA256SUMS'} {dest}")
