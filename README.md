# DRAX CTF Solver

A [Claude Code](https://claude.com/claude-code) plugin that helps you solve capture-the-flag and digital forensics challenges, prove the answer, and explain it.

It has two parts:

- **A skill** that gives Claude a method: read the rules, test every record, reject decoys, check the answer a second way.
- **15 offline tools** in one command, `drax.py`. They also work without Claude. They need only Python 3.11 or newer, on Windows, Linux or macOS.

It is a general solver. The ten [examples](examples/make_examples.py) are made up and only show how it works.

## What it covers

| Full tool support | Guidance and suggested tools |
|---|---|
| CSV and register matching, offline websites, access control, packet captures, log timelines, file integrity | live web applications, reverse engineering, binary exploitation |
| BMP and PNG hidden data, hashes from dates or word lists | JPEG, audio and video hiding |
| Base64, hex, Caesar, Vigenere, Atbash, XOR | RSA, AES and custom cryptography |
| first look at suspicious files, saved web responses | memory and disk images, OSINT |

## Install

### 1. Python and Git

Windows (PowerShell):

```powershell
winget install -e --id Python.Python.3.13
winget install -e --id Git.Git
```

Kali, Debian or Ubuntu:

```bash
sudo apt update && sudo apt install -y python3 git
```

Open a new terminal afterwards.

### 2. The plugin

From GitHub, inside Claude Code:

```
/plugin marketplace add amin12tt/drax-ctf-solver
/plugin install drax-ctf-solver@drax
```

From a downloaded folder, in a terminal:

```
claude plugin marketplace add C:\path\to\drax-ctf-solver
claude plugin install drax-ctf-solver@drax
```

Restart Claude Code.

### 3. Check it

In the `drax-ctf-solver` folder:

```
python tests/run_tests.py
```

It should end with `ALL PASSED`. On Linux and macOS, type `python3`.

## Use it with Claude

Open Claude Code in the folder with your challenge and describe it:

> Solve this CTF question. The evidence is in evidence.zip. The question is: ...

Or start the skill yourself:

```
/drax-ctf-solver:solve the question is in question.pdf
```

**Check your competition's rules on AI first.** The skill will ask you to sort out any conflict before it starts, and expects you to say that AI was used.

## Use the tools without Claude

```
cd drax-ctf-solver/skills/solve/scripts
python drax.py --help
```

| Task | Command |
|---|---|
| First look at a file or folder | `python drax.py scout PATH` |
| Open an evidence ZIP safely | `python drax.py intake evidence.zip` |
| Filter a CSV | `python drax.py csv show books.csv shelf=B2 status=lent` |
| Join two CSV files | `python drax.py csv join auth.csv app.csv --on session_id` |
| Offline website: comments, backups | `python drax.py web FOLDER` |
| Policy against observed access | `python drax.py access policy.csv observed.csv` |
| Packet capture: HTTP requests | `python drax.py pcap http capture.pcap` |
| Packet capture: one TCP stream | `python drax.py pcap stream capture.pcap 7` |
| Hidden text in a BMP or PNG | `python drax.py lsb auto image.png` |
| One timeline from several logs | `python drax.py timeline auth.log access.log --tz +08:00` |
| Failures before each login | `python drax.py timeline auth.log --tz +08:00 --logins` |
| Find a changed file | `python drax.py integrity verify baseline.csv FOLDER` |
| Which date gives this hash? | `python drax.py hashmatch HASH --dates 1900-2030` |
| Vigenere with a key | `python drax.py cipher vigenere TEXT --key KEY` |
| Vigenere without a key | `python drax.py cipher crib TEXT` |
| XOR with an unknown single byte | `python drax.py cipher xor HEX` |
| Base64, hex, ROT13 and more | `python drax.py decode TEXT` |
| Suspicious file, without running it | `python drax.py triage FILE` |
| Saved web response | `python drax.py http response.txt` |
| Keep output as evidence | `python drax.py save LABEL -- COMMAND` |

`survey.sh` in the same folder collects a read-only overview of a Linux server you are authorised to examine.

## Try the examples

This creates ten made-up challenges:

```
python examples/make_examples.py my_examples
```

Read `my_examples/QUESTIONS.md`, then ask Claude: "Solve question 4 in my_examples without opening ANSWER_KEY.json". Compare with the key when you finish.

| Example | Main command | The trap |
|---|---|---|
| 1 Inventory | `csv join` | every device has a flag |
| 2 Website | `web` | a backup from an old release |
| 3 Access | `access` | flags on records the user may read |
| 4 Packets | `pcap http` | another client's successful order |
| 5 Hidden image | `lsb` | choosing the wrong channel |
| 6 Logs | `timeline --logins`, `csv join` | shuffled rows |
| 7 Changed file | `integrity` | every file has a flag |
| 8 Register | `csv show` | rows that match two of three |
| 9 Hash and cipher | `hashmatch`, `cipher crib` | the newline that `echo` adds |
| 10 More | `lsb`, `cipher xor` | |

## Optional: other useful tools

DRAX does not need these. They are useful for a second check and for showing evidence on screen.

Kali, everything in one command:

```bash
sudo apt update && sudo apt install -y \
  wireshark tshark nmap tcpdump sqlite3 libimage-exiftool-perl binwalk xxd file binutils \
  hashcat john hashid hash-identifier jq hexedit mupdf-tools curl openssl firefox-esr \
  python3-scapy python3-pil python3-pefile python3-bs4 python3-docx python3-pypdf
```

On Debian or Ubuntu, leave out `hash-identifier`, and use `firefox` in place of `firefox-esr` on Ubuntu.

Windows (PowerShell):

```powershell
winget install -e --id WiresharkFoundation.Wireshark
winget install -e --id SQLite.SQLite
winget install -e --id OliverBetz.ExifTool
winget install -e --id Insecure.Nmap
python -m pip install scapy pillow pefile beautifulsoup4 python-docx pypdf
```

| Tool | Used for |
|---|---|
| Wireshark, TShark, Scapy | showing and checking packet findings |
| SQLite | a second check of log correlation |
| Pillow, xxd | a second check of the hidden message |
| sha256sum, OpenSSL | a second check of hashes |
| Firefox | offline websites |
| pefile | more detail on Windows programs in `triage` |
| MuPDF, python-docx | reading question sheets in PDF or Word |

Use Nmap only on targets you are authorised to scan.

## Limits

- `lsb` reads uncompressed 24 and 32-bit BMP, and 8-bit non-interlaced RGB or RGBA PNG.
- `pcap` does not decrypt TLS or read HTTP/2.
- `triage` sees readable content only. A clean result does not mean a file is safe.
- The right-hand column of "What it covers" has guidance only, no built-in tools.
- Claude can be wrong. Do not submit an answer that has not been checked a second way.

## Responsible use

For competitions, coursework and systems you are authorised to examine. Do not use it to break competition rules or to access systems without permission.

## Contributing

Add a made-up fixture and a test for every new feature, and run `python tests/run_tests.py`. Never commit real competition evidence, flags, names or passwords.

## Licence

[MIT](LICENSE)
