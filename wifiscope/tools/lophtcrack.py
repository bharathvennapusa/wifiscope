"""L0phtCrack — Windows password auditor (Rippling list #4).

L0phtCrack is GUI-driven Windows software (recently re-open-sourced). It is
not strictly a WiFi cracker, but in a real WiFi audit it shows up at the
moment you pivot from the AP to the admin's Windows workstation and want to
audit cached / domain credentials. We expose a thin launcher: we look for the
binary on PATH, in ``C:\\Program Files\\L0phtCrack``, and fall back to
printing manual-use instructions.
"""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Optional

from wifiscope.tools.base import CrackResult, ToolWrapper

CANDIDATE_PATHS = [
    Path(r"C:\Program Files\L0phtCrack 7\lc7.exe"),
    Path(r"C:\Program Files (x86)\L0phtCrack 7\lc7.exe"),
    Path(r"C:\Program Files\L0phtCrack\lc.exe"),
]


class L0phtCrack(ToolWrapper):
    name = "l0phtcrack"
    binary = "lc7"
    description = (
        "Windows-native password auditing tool. Specializes in NTLM / LM "
        "hashes, with built-in audit-quality reporting. In a WiFi audit we "
        "use it on the admin workstation step (post-PSK) to evaluate cached "
        "domain credentials."
    )
    defenses = [
        "Disable LM hashing system-wide via Group Policy",
        "Conduct regular Windows-domain password audits",
        "Implement strong Active Directory password policies",
        "Monitor SAM file access attempts",
        "Enable Windows Defender Credential Guard",
    ]

    def _find_executable(self) -> Optional[Path]:
        on_path = shutil.which(self.binary) or shutil.which("lc")
        if on_path:
            return Path(on_path)
        for cand in CANDIDATE_PATHS:
            if cand.exists():
                return cand
        return None

    def is_available(self) -> bool:
        return self._find_executable() is not None

    def version(self) -> str:
        exe = self._find_executable()
        return f"installed at {exe}" if exe else "not installed"

    def launch_gui(self) -> CrackResult:
        """Spawn the L0phtCrack GUI for the operator to drive manually."""
        exe = self._find_executable()
        if exe is None:
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=[
                    "L0phtCrack not found. Install from the official site "
                    "(https://github.com/l0phtcrack/l0phtcrack-7).",
                    "Manual workflow: File -> New session -> Import (PWDUMP/SAM) "
                    "-> Begin Auditing.",
                ],
            )
        try:
            subprocess.Popen([str(exe)])
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=[f"launched {exe}"],
            )
        except OSError as exc:
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=0.0,
                notes=[f"failed to launch L0phtCrack: {exc}"],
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
                "L0phtCrack does not crack WPA. Use it on Windows-side "
                "credentials cached on the AP / admin host (NTLM/LM/MD4)."
            ],
        )
