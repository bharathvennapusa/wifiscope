"""Ophcrack — Windows rainbow-table cracker (Rippling list #5).

Like L0phtCrack, Ophcrack targets Windows hashes (LM/NTLM) using rainbow
tables. We treat it the same way: discover the binary, optionally launch
its CLI mode against an exported NTLM hash file, and otherwise document
how to use the GUI / LiveCD.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Optional

from wifiscope.tools.base import CrackResult, ToolWrapper


class Ophcrack(ToolWrapper):
    name = "ophcrack"
    binary = "ophcrack"
    description = (
        "Rainbow-table cracker for Windows LM/NTLM hashes. Effective when "
        "tables are sized appropriately and hashes are unsalted (as Windows "
        "LM and stock NTLM both are). Used in the WiFi-audit pipeline only "
        "for NTLM hashes recovered from the admin workstation."
    )
    defenses = [
        "Disable LM hashing system-wide",
        "Implement complex password requirements (length over class)",
        "Monitor for unauthorized boot attempts (LiveCD attack vector)",
        "Deploy full-disk encryption (BitLocker, dm-crypt)",
        "Restrict physical access to systems",
    ]

    def is_available(self) -> bool:
        return shutil.which(self.binary) is not None

    def crack_ntlm_file(self, hash_file: Path, tables_dir: Path) -> CrackResult:
        """Run Ophcrack in CLI mode against a pwdump-format file."""
        if not self.is_available():
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=["ophcrack not installed"],
            )
        cmd = [
            self.binary,
            "-g",
            "-d", str(tables_dir),
            "-f", str(hash_file),
        ]
        result = self._run(cmd)
        m = re.search(
            r"^\s*\S+\s+\S+\s+(\S+)\s*$",
            result.stdout,
            re.MULTILINE,
        )
        if m:
            result.cracked = True
            result.password = m.group(1)
        return result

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
                "Ophcrack does not crack WPA. Use it for Windows LM/NTLM "
                "hashes recovered post-PSK from the admin workstation."
            ],
        )
