"""CrackStation — web service that looks up unsalted hashes against a 15B+
pre-computed table (Rippling list #3).

Important: CrackStation is essentially useless against WPA/WPA2 PSKs because
the WPA handshake includes the SSID as a salt — so the same password under
two different SSIDs has two different hashes. CrackStation is therefore
included for the **post-capture** step, where the analyst pivots from a
cracked PSK or admin-portal hash they recovered along the way (e.g. from a
router admin page leaking an MD5/SHA1 of an admin password).

We do not auto-submit; we open the browser to the lookup URL and let the
operator paste the hash by hand. This is intentional — CrackStation does
not have an official scriptable API, and bulk-scraping is against TOS.
"""
from __future__ import annotations

import re
import urllib.parse
import webbrowser
from pathlib import Path
from typing import Optional

from wifiscope.tools.base import CrackResult, ToolWrapper

CRACKSTATION_URL = "https://crackstation.net/"

_HEX_RE = re.compile(r"^[0-9a-fA-F]{16,128}$")


class CrackStation(ToolWrapper):
    name = "crackstation"
    binary = ""
    description = (
        "Web-based pre-computed lookup of unsalted password hashes. Not "
        "usable against WPA PSKs (which are salted with the SSID), but very "
        "useful against any unsalted MD5/SHA1/NTLM hashes you recover from "
        "the AP's admin interface during the audit."
    )
    is_online = True
    defenses = [
        "Always salt password hashes — and salt them per-user",
        "Use a modern KDF (Argon2id, scrypt, bcrypt) with a high cost factor",
        "Audit your stored hashes against breach corpora regularly",
        "Rate-limit and monitor bulk hash-lookup attempts on your endpoints",
    ]

    def is_available(self) -> bool:
        return True

    def version(self) -> str:
        return "online service (crackstation.net)"

    def lookup(self, hash_value: str, *, open_browser: bool = True) -> CrackResult:
        """Open CrackStation in a browser, pre-populated with ``hash_value``.

        We do not POST programmatically — see the module docstring.
        """
        h = hash_value.strip()
        if not _HEX_RE.match(h):
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=[
                    "input is not a hex hash (16-128 hex chars). "
                    "CrackStation is only useful for unsalted hex hashes."
                ],
            )
        url = f"{CRACKSTATION_URL}?hashes={urllib.parse.quote(h)}"
        if open_browser:
            try:
                webbrowser.open_new_tab(url)
            except Exception:
                pass
        return CrackResult(
            tool=self.name,
            cracked=False,
            password=None,
            elapsed_seconds=0.0,
            notes=[
                f"open in browser: {url}",
                "paste the hash into the form and review the result manually",
            ],
        )

    def crack_handshake(
        self,
        capture_path: Path,
        wordlist: Path,
        bssid: Optional[str] = None,
    ) -> CrackResult:
        return CrackResult(
            tool=self.name,
            cracked=False,
            password=None,
            elapsed_seconds=0.0,
            notes=[
                "CrackStation cannot crack WPA handshakes — WPA is salted "
                "with the SSID. Use Hashcat / John / Aircrack-ng instead, "
                "and reserve CrackStation for unsalted ancillary hashes."
            ],
        )
