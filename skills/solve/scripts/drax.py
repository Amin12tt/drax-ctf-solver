#!/usr/bin/env python3
"""DRAX CTF Solver: one command for all the tools. Offline, Python 3.11 or newer, standard library only.

  python drax.py COMMAND [options]        python drax.py COMMAND --help

  scout      START HERE: look at a file or folder, suggest the right command, list possible flags
  intake     extract an evidence ZIP safely, keep read-only originals, record hashes
  save       run a command and keep its exact output as evidence

  csv        filter, join and count CSV files, with source line numbers
  web        offline website: comments, hidden fields, unlinked and backup files
  access     compare an access policy with what was observed
  pcap       packet capture: conversations, HTTP pairs, DNS, TCP streams, search
  lsb        hidden data in the low bits of a BMP or PNG image
  timeline   merge logs into one timeline; failures before each successful login
  integrity  check files against SHA-256 baselines; compare two text files
  hashmatch  find which date or word produces a given hash
  cipher     Vigenere with a key, or recover the key from a guessed phrase; Caesar; Atbash; XOR
  decode     Base64, Base32, hex, binary, decimal, URL, ROT-N
  triage     examine a suspicious file without running it
  http       review a saved HTTP response: headers, cookies, exposure

The tools show evidence. They do not decide that a flag is right: check it against the question.
"""
import pathlib, subprocess, sys

TOOLS = {"scout": "scout", "intake": "intake", "save": "save", "csv": "csvjoin", "web": "webscan", "access": "access", "pcap": "pcap", "lsb": "lsb",
         "timeline": "timeline", "integrity": "integrity", "hashmatch": "hashmatch", "cipher": "cipher", "decode": "decode", "triage": "triage", "http": "httpreview"}


def run_tool(tool, args):
    """Run one tool in this (isolated) process and turn file errors into one clear line."""
    import os, runpy
    sys.argv = [tool, *args]
    try:
        runpy.run_path(tool, run_name="__main__"); sys.stdout.flush()
    except BrokenPipeError:  # output was piped to a program that stopped reading, such as head
        os.dup2(os.open(os.devnull, os.O_WRONLY), 1)
    except OSError as e:
        print(f"Cannot use {e.filename or 'the file'}: {e.strerror or e}", file=sys.stderr); sys.exit(2)


if __name__ == "__main__":
    if len(sys.argv) > 2 and sys.argv[1] == "--run-tool":  # internal: see the end of this file
        run_tool(sys.argv[2], sys.argv[3:]); sys.exit(0)
    if sys.version_info < (3, 11):
        sys.exit("DRAX needs Python 3.11 or newer; this is " + sys.version.split()[0])
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help", "help"):
        print(__doc__); sys.exit(0)
    if sys.argv[1] not in TOOLS:
        sys.exit(f"Unknown command '{sys.argv[1]}'. Run: python drax.py --help")
    tool = pathlib.Path(__file__).resolve().parent / (TOOLS[sys.argv[1]] + ".py")
    args = sys.argv[2:]
    if args in (["--help"], ["-h"]):  # several tools print their usage when called without arguments
        import ast
        print(ast.get_docstring(ast.parse(tool.read_text(encoding="utf-8")))); sys.exit(0)
    # -I: a file named json.py in an evidence folder cannot be imported. -X utf8: same text handling on Windows.
    try:
        sys.exit(subprocess.run([sys.executable, "-I", "-X", "utf8", str(pathlib.Path(__file__).resolve()), "--run-tool", str(tool), *args]).returncode)
    except KeyboardInterrupt:
        sys.exit(130)
