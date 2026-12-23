# Playbooks

## Choose the category

| You have | Go to | DRAX covers it? |
|---|---|---|
| CSV files, registers, scan reports | Find one record among many | yes |
| Saved website files | Offline website | yes |
| A policy and results | Broken access control | yes |
| `.pcap`, `.pcapng` | Packet capture | yes, except TLS and HTTP/2 |
| BMP or PNG image | Hidden data in an image | yes |
| JPEG, audio, video | exiftool, binwalk, steghide, Audacity (spectrogram) | guidance only |
| Logs | Who logged in | yes |
| Files and a hash list | Changed file | yes |
| One hash | Hash | dates, word lists, known text |
| Unreadable text | Cipher or encoding | encodings, Caesar, Vigenere, Atbash, XOR |
| RSA, AES or custom crypto | read the source for small keys, reused nonces or ECB; SageMath, RsaCtfTool | guidance only |
| Live web challenge | source, cookies, `robots.txt`, then the parameters the page uses; Burp Suite | reviews saved responses |
| Program to reverse | `triage`, then Ghidra; run it only in a disposable VM | first look only |
| Program to exploit | checksec, GDB with pwndbg, pwntools | guidance only |
| Memory or disk image | Volatility 3, Autopsy | guidance only |
| Photo or name to look up (OSINT) | metadata, reverse image search, maps; public sources only | guidance only |

Challenges often chain: a file inside a file, or an encoding around a cipher. Run `scout` again on everything you recover.

`drax` below means `python <skill folder>/scripts/drax.py`. Add `--help` to any command for its options.

## Find one record among many (inventory, scan report, register)

```
drax csv show books.csv shelf=B2 status=lent
drax csv join a.csv b.csv --on ip_address=ip status=open
drax csv find VALUE a.csv b.csv
```

- Apply every condition. For a decoy, name the condition it fails.
- Final tasks often reuse earlier findings. Search for all the references together; rows that match two of three are traps.

## Offline website, exposed backup

`drax web FOLDER` lists comments, hidden fields, links, files nothing links to and backup files.

- Find the current release in the visible page, then the backup whose own release value matches it.
- Why it matters: anyone who reaches the site can download the backup. Fix: keep backups out of the web folder, strip comments, check before deployment.

## Broken access control

Write the policy as `role,record,action,expected` and the results as `user,role,record,action,observed`, then `drax access policy.csv observed.csv`.

- Test every record. A flag on a record the user may see is a decoy.
- Authentication asks who you are (401). Authorization asks what you may do (403).
- Fix: check the role on the server for every request, and deny by default.

## Packet capture

```
drax pcap summary FILE
drax pcap http FILE
drax pcap stream FILE N
drax pcap dns FILE
```

- Filter by the assigned client first, then by the result (200, not 403).
- Give packet and stream numbers. Show them in Wireshark with `tcp.stream == N` or `frame.number == N`.
- No HTTP? Try `summary`, `search` and `dns`. Long or random-looking DNS names may carry data. TLS content needs a supplied key.

## Hidden data in an image

- Read the note first and turn it into settings: channel, bit, direction, bit order, where it stops.
- `drax lsb get IMAGE --channels r --scan top --bit 0 --pack msb`, or `drax lsb auto IMAGE`.
- BMP stores the bottom row first and each pixel as blue, green, red. `lsb info` shows data after the pixels.
- BMP and 8-bit PNG are supported. Use zsteg for other PNG types. JPEG loses low bits; look at metadata and appended data instead.
- Check: decode it a second way, and show that a wrong channel gives noise.

## Who logged in? Log correlation

```
drax timeline auth.csv app.csv --tz +08:00
drax timeline auth.log --tz +08:00 --logins
drax csv join auth.csv app.csv --on session_id
```

- Sort by time. Files are often shuffled on purpose.
- `--tz` is the zone of entries that carry none. Confirm it.
- Link the logs with a shared key, usually the session ID.
- Failures then success is consistent with password guessing. It does not prove who was typing.

## Changed file

`drax integrity verify BASELINE FOLDER`, then `drax integrity diff GOOD CHANGED`.

- No good copy? Compare the settings with the policy. Then undo the change in memory: if the hash equals the baseline, that was the only change.
- Watch for spaces at the end of a line and line endings.

## Hash

- Hex length: 32 MD5, 40 SHA-1, 64 SHA-256, 128 SHA-512. Other algorithms share these lengths.
- A hash cannot be decrypted. Use the clue to list candidates: `drax hashmatch HASH --dates 1900-2030`, `--words FILE`, `--try TEXT`.
- `echo` adds a newline and changes the hash. Demonstrate with `printf %s TEXT | sha256sum`.
- Windows: `python -c "import hashlib;print(hashlib.sha256(b'TEXT').hexdigest())"`

## Cipher or encoding

1. `drax decode TEXT` tries encodings and all Caesar shifts.
2. Key given: `drax cipher vigenere TEXT --key KEY`.
3. Result is nonsense: the key is probably for another question. Ask again and have it spelled out.
4. No key: `drax cipher crib TEXT`, or `--guess "THE SECRET IS"`. Ciphertext minus the guessed words gives the key; a repeating word confirms it.
5. Hex that decodes to nonsense: `drax cipher xor HEX` tries every single-byte key. For a longer key, `--guess "flag{"` shows the key under text you expect.
6. The rules said to get the key from someone? Say that it was recovered, and ask if that is accepted.

If the text reads "the flag is ...", the flag is the part after it, not the whole sentence.

## Suspicious file

`drax triage FILE --strings 50`. Never run it.

- High entropy may mean packed or encrypted, but ZIP, PNG and JPEG are always high.
- Text in a file shows what it contains, not what it did. Look for the same address or name in a log or capture.
- Report each indicator with its value, location, second source and confidence.
- Response order: isolate, preserve evidence, remove, restore, improve.

## Web server response

Save it with `curl -si URL -o response.txt` (authorised target only), then `drax http response.txt`. A missing header is a hardening gap, not proof of a break-in.

## Authorised Linux server

`ssh USER@HOST sh < scripts/survey.sh > survey.txt` collects a read-only overview.

| Symptom | Likely cause |
|---|---|
| Refused from outside, works on the server | listens on 127.0.0.1 only |
| Timeout from outside, works on the server | firewall or route |
| Refused on both | service stopped |
| 403 on a file that exists | permissions, parent folder or access rule |
| Names fail, IP addresses work | DNS |

## Not covered

Memory dumps (use Volatility 3), Windows event logs (Event Viewer or Chainsaw), disk images (Autopsy), binary exploitation and reverse engineering (Ghidra). Say so early and suggest the tool.
