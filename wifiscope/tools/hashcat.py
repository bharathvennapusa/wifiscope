"""Hashcat — high-performance GPU password cracker (Rippling list #1).

For WPA/WPA2 we feed Hashcat the modern ``-m 22000`` mode, which expects a
``hcxpcapngtool``-converted ``.22000`` file (or equivalently ``.hccapx`` via
``-m 2500`` on older versions). When the user gives us a raw ``.cap`` we try
to convert it transparently using ``hcxpcapngtool``.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from wifiscope.tools.base import CrackResult, ToolWrapper


class Hashcat(ToolWrapper):
    name = "hashcat"
    binary = "hashcat"
    description = (
        "GPU-accelerated password recovery. Mode 22000 (WPA-PBKDF2-PMKID+EAPOL) "
        "is the modern path for cracking captured WiFi handshakes."
    )
    defenses = [
        "Use unique, long salts for each password (n/a to WPA — but applies "
        "to any non-WPA hashes recovered alongside)",
        "Run regular password audits to identify weak PSKs proactively",
        "Monitor authentication logs for brute-force patterns",
        "Set up alerts for multiple failed authentication attempts",
        "Adopt WPA3 — its SAE handshake is far more resistant to offline crack",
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
                notes=["hashcat not installed"],
            )

        capture_path = Path(capture_path)
        notes = []

        if capture_path.suffix.lower() in {".cap", ".pcap", ".pcapng"}:
            converted = capture_path.with_suffix(".22000")
            converter = shutil.which("hcxpcapngtool")
            if converter is None:
                return CrackResult(
                    tool=self.name,
                    cracked=False,
                    password=None,
                    elapsed_seconds=0.0,
                    notes=[
                        "hcxpcapngtool not found — needed to convert .cap -> .22000",
                        "install hcxtools (https://github.com/ZerBea/hcxtools)",
                    ],
                )
            subprocess.run(
                [converter, "-o", str(converted), str(capture_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if not converted.exists() or converted.stat().st_size == 0:
                return CrackResult(
                    tool=self.name,
                    cracked=False,
                    password=None,
                    elapsed_seconds=0.0,
                    notes=["hcxpcapngtool produced no output (no handshake?)"],
                )
            target = converted
            notes.append(f"converted {capture_path.name} -> {converted.name}")
        else:
            target = capture_path

        potfile = capture_path.with_suffix(".pot")
        cmd = [
            self.binary,
            "-m", "22000",
            "-a", "0",
            "--quiet",
            "--potfile-path", str(potfile),
            str(target),
            str(wordlist),
        ]
        result = self._run(cmd)
        result.notes.extend(notes)

        if potfile.exists() and potfile.stat().st_size > 0:
            line = potfile.read_text(encoding="utf-8", errors="ignore").splitlines()[-1]
            password = line.split(":")[-1] if ":" in line else line
            result.cracked = True
            result.password = password
            return result

        m = re.search(r"^\s*[0-9a-f:]+:(.+)$", result.stdout, re.MULTILINE)
        if m:
            result.cracked = True
            result.password = m.group(1).strip()
        return result
