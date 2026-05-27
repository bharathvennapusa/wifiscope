"""Aircrack-ng — the WiFi-specific tool from the Rippling list (#6).

We wrap two of the suite's binaries:

* ``airodump-ng`` for capturing the 4-way WPA handshake into a ``.cap`` file,
* ``aircrack-ng`` for offline dictionary attack against the captured PSK.

The deauth helper (``aireplay-ng``) is intentionally NOT exposed by default —
sending deauth frames is the most legally fraught step and almost always
requires explicit authorization beyond the gate we already have.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Optional

from wifiscope.tools.base import CrackResult, ToolWrapper


class Aircrack(ToolWrapper):
    name = "aircrack-ng"
    binary = "aircrack-ng"
    description = (
        "Comprehensive WiFi-security suite — captures WPA/WPA2 4-way "
        "handshakes (airodump-ng) and runs CPU dictionary attacks against "
        "the captured PSK."
    )
    defenses = [
        "Migrate to WPA3 where the AP supports it",
        "Use enterprise (802.1X / EAP) authentication instead of PSK",
        "Conduct regular wireless security audits",
        "Monitor for deauthentication attacks (a precursor to handshake capture)",
        "Deploy a wireless intrusion-detection system (WIDS)",
    ]

    def airodump_available(self) -> bool:
        return shutil.which("airodump-ng") is not None

    def capture_handshake(
        self,
        *,
        bssid: str,
        channel: str,
        interface: str,
        out_prefix: Path,
        seconds: int = 60,
    ) -> Path:
        """Run airodump-ng for ``seconds`` seconds and return the ``-01.cap``."""
        if not self.airodump_available():
            raise FileNotFoundError(
                "airodump-ng not found on PATH. Install the aircrack-ng suite."
            )
        out_prefix = Path(out_prefix)
        out_prefix.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            "airodump-ng",
            "--bssid", bssid,
            "--channel", str(channel),
            "--write", str(out_prefix),
            "--output-format", "pcap",
            interface,
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            time.sleep(seconds)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
        cap = Path(f"{out_prefix}-01.cap")
        if not cap.exists():
            raise RuntimeError(
                f"airodump-ng did not produce a capture at {cap}. Make sure "
                "the interface is in monitor mode and the channel/BSSID match."
            )
        return cap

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
                notes=["aircrack-ng not installed"],
            )
        cmd = [self.binary, "-w", str(wordlist), str(capture_path)]
        if bssid:
            cmd[1:1] = ["-b", bssid]
        result = self._run(cmd)
        match = re.search(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", result.stdout)
        if match:
            result.cracked = True
            result.password = match.group(1)
        return result
