"""John the Ripper — flexible CPU cracker with rule-based mutations
(Rippling list #2).

For WPA we use the Jumbo build's ``wpapcap2john`` helper to turn a ``.cap``
into a hash file John understands, then run ``john --format=wpapsk``.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from wifiscope.tools.base import CrackResult, ToolWrapper


class JohnTheRipper(ToolWrapper):
    name = "john"
    binary = "john"
    description = (
        "Open-source password cracker that auto-detects hash type and supports "
        "rule-based mutations (the legendary KoreLogic/Jumbo rules). Useful "
        "when Hashcat isn't available or the target host has no GPU."
    )
    defenses = [
        "Enforce a strong, length-based password policy (16+ chars)",
        "Use modern hashing algorithms (Argon2 / scrypt / bcrypt)",
        "Audit hashing methods regularly for downgrade",
        "Restrict / monitor access to password hash files",
        "Implement account-lockout policies",
    ]

    def crack_handshake(
        self,
        capture_path: Path,
        wordlist: Path,
        bssid: Optional[str] = None,
    ) -> CrackResult:
        if not self.is_available():
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=["john not installed"],
            )

        wpa2john = shutil.which("wpapcap2john") or shutil.which("hccap2john")
        if wpa2john is None:
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=[
                    "wpapcap2john / hccap2john not found — required to convert "
                    ".cap into a john hash file. Install john-jumbo."
                ],
            )

        capture_path = Path(capture_path)
        hash_file = capture_path.with_suffix(".john.hash")
        with hash_file.open("w", encoding="utf-8") as fh:
            subprocess.run(
                [wpa2john, str(capture_path)],
                stdout=fh,
                stderr=subprocess.DEVNULL,
                check=False,
            )

        if not hash_file.exists() or hash_file.stat().st_size == 0:
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=["wpapcap2john produced no hash (no valid handshake?)"],
            )

        cmd = [
            self.binary,
            f"--wordlist={wordlist}",
            "--rules=Wordlist",
            "--format=wpapsk",
            str(hash_file),
        ]
        result = self._run(cmd)

        show = subprocess.run(
            [self.binary, "--show", "--format=wpapsk", str(hash_file)],
            capture_output=True,
            text=True,
            check=False,
        )
        m = re.search(r":([^:]+):\s*\(.*\)\s*$", show.stdout, re.MULTILINE)
        if not m:
            m = re.search(r":([^:]+):", show.stdout)
        if m and "0 password hashes cracked" not in show.stdout:
            result.cracked = True
            result.password = m.group(1)
        return result
