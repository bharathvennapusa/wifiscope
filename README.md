# wifiscope

A WiFi password **security audit** toolkit that orchestrates the six well-known
password-cracker tools mentioned in the [Rippling password-cracker
guide](https://www.rippling.com/blog/password-cracker#6-password-cracker-tools)
and applies them to the WiFi auditing workflow.

| # | Tool | Role in `wifiscope` |
|---|------|---------------------|
| 1 | **Aircrack-ng** | Scan networks, capture WPA/WPA2 4-way handshake, crack with built-in engine |
| 2 | **Hashcat** | GPU-accelerated cracking of the captured `.hccapx` / `.22000` handshake |
| 3 | **John the Ripper** | CPU cracking with rule-based mutations (`--rules=Wordlist`) |
| 4 | **CrackStation** | Lookup of any leaked hash via [crackstation.net](https://crackstation.net) (informational only — WPA hashes are salted, so this is used for ancillary hashes) |
| 5 | **L0phtCrack** | Cross-reference Windows-side credentials cached on the AP/router admin host |
| 6 | **Ophcrack** | Rainbow-table audit of any unsalted hashes recovered during the audit |

> Of the six tools, only Aircrack-ng targets WiFi directly. The others are
> brought into the pipeline for the **post-capture hash analysis** step, which
> is exactly how a real security analyst chains them together.

---

## STOP — read this first

This tool is for **authorized security testing only**.

You may run it against:

- A WiFi network that **you own**, OR
- A WiFi network for which you have **explicit, written authorization** from
  the owner to test (a signed scope-of-work / pen-test agreement).

Running this tool against any other network is a crime in virtually every
jurisdiction (e.g. in the U.S. it violates the
[Computer Fraud and Abuse Act, 18 U.S.C. § 1030](https://www.law.cornell.edu/uscode/text/18/1030)).
The author and contributors accept no liability for misuse. Every run of
`wifiscope` writes a permanent entry to `audit.log` recording the operator,
target, and timestamp.

---

## Install

```bash
git clone <this repo>
cd wifi
python -m pip install -e .
```

Then install the system-level cracking tools you intend to actually exercise.
`wifiscope` will gracefully skip any tool it cannot find on `PATH`.

| OS | One-shot install |
|----|------------------|
| Kali / Debian / Ubuntu | `sudo apt install aircrack-ng hashcat john` |
| macOS (brew) | `brew install aircrack-ng hashcat john-jumbo` |
| Windows | Use [Hashcat binaries](https://hashcat.net/hashcat/), [Aircrack-ng for Windows](https://www.aircrack-ng.org/), [John the Ripper Jumbo](https://www.openwall.com/john/) and add them to `PATH` |

L0phtCrack and Ophcrack are GUI tools — `wifiscope` invokes them or
documents their usage. CrackStation is an online service.

---

## Usage

`wifiscope` is one CLI with subcommands:

```text
wifiscope doctor            # check which tools are available on this system
wifiscope scan              # list nearby WiFi networks (no cracking)
wifiscope capture --bssid <BSSID> --channel <N> --out hs.cap
wifiscope crack hs.cap --wordlist rockyou.txt --engine aircrack
wifiscope crack hs.cap --wordlist rockyou.txt --engine hashcat
wifiscope crack hs.cap --wordlist rockyou.txt --engine john
wifiscope lookup <hash>     # CrackStation web lookup (non-WPA hashes)
wifiscope audit --ssid "MyHomeNetwork" --wordlist rockyou.txt
wifiscope report            # render audit.log into a markdown report
```

The `audit` subcommand runs the full pipeline end-to-end:
authorization-gate → scan → handshake-capture → crack → strength-rating → report.

### Example: assess your own home network

```bash
wifiscope audit --ssid "MyHomeNetwork" \
                --wordlist /usr/share/wordlists/rockyou.txt \
                --engine hashcat \
                --authorize "I own MyHomeNetwork (Robert Smith, 2026-05-27)"
```

If `wifiscope` cracks the password in a reasonable time, your password is
**weak** and you should rotate it. If it does not crack against rockyou.txt
plus rule-based mutations, your password is, at minimum, not in the public
breach corpora.

---

## Strength rating

After a crack run, `wifiscope` rates the password using the time-to-crack and
keyspace estimate:

| Verdict | Meaning |
|---------|---------|
| `CRITICAL`  | Cracked in under 10 seconds |
| `WEAK`      | Cracked in under 1 hour |
| `MODERATE`  | Cracked in under 24 hours |
| `STRONG`    | Not cracked with the given wordlist + rules |

`STRONG` does **not** mean uncrackable — only that this specific audit run
did not find it. WPA2-PSK with a 20+ character random passphrase remains the
practical recommendation; WPA3 is the strategic recommendation.

---

## Defenses (mirroring the Rippling article)

For each of the six tools, `wifiscope report` prints the corresponding
defenses straight from the source article:

- **Hashcat / John** → strong salts, modern KDFs (Argon2/scrypt/bcrypt),
  account-lockout, audit logging
- **CrackStation** → never store unsalted hashes
- **L0phtCrack / Ophcrack** → disable LM hashing, enforce strong AD policy,
  full-disk encryption, Credential Guard
- **Aircrack-ng** → move to **WPA3**, use enterprise (802.1X) auth instead of
  PSK, deploy a wireless IDS, and rotate the PSK regularly

---

## Project layout

```
wifi/
├── pyproject.toml
├── README.md
├── LICENSE
├── .gitignore
├── audit.log                # created on first run, never committed
├── wordlists/
│   └── sample.txt
├── wifiscope/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py               # click-based CLI orchestrator
│   ├── auth.py              # explicit-authorization gate
│   ├── audit_log.py         # append-only audit logger
│   ├── scanner.py           # cross-platform WiFi scanner
│   ├── strength.py          # password strength rating
│   ├── report.py            # markdown report generator
│   └── tools/
│       ├── __init__.py
│       ├── base.py          # ToolWrapper base class
│       ├── aircrack.py
│       ├── hashcat.py
│       ├── john.py
│       ├── crackstation.py
│       ├── lophtcrack.py
│       └── ophcrack.py
└── tests/
    └── test_strength.py
```

## License

MIT — see [LICENSE](LICENSE).
