"""Cross-platform WiFi network scanner.

The scanner is a thin shell-out wrapper:

* Windows: ``netsh wlan show networks mode=bssid``
* Linux:   ``iwlist <iface> scan`` or ``nmcli -f ALL device wifi list``
* macOS:   ``/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport -s``

If none of the above is available we return an empty list — wifiscope still
works, you just have to specify the BSSID/channel manually for ``capture``.
"""
from __future__ import annotations

import platform
import re
import shutil
import subprocess
from dataclasses import dataclass, asdict
from typing import Any, Dict, List


@dataclass
class Network:
    ssid: str
    bssid: str = ""
    channel: str = ""
    signal: str = ""
    security: str = ""
    raw: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return asdict(self)


def scan() -> List[Network]:
    system = platform.system()
    if system == "Windows":
        return _scan_windows()
    if system == "Darwin":
        return _scan_macos()
    if system == "Linux":
        return _scan_linux()
    return []


def _run(cmd: List[str], timeout: int = 30) -> str:
    try:
        out = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return out.stdout
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ""


def _scan_windows() -> List[Network]:
    output = _run(["netsh", "wlan", "show", "networks", "mode=bssid"])
    if not output:
        return []
    networks: List[Network] = []
    current: Network | None = None
    for raw_line in output.splitlines():
        line = raw_line.rstrip()
        m = re.match(r"^SSID\s+\d+\s+:\s*(.*)$", line)
        if m:
            if current is not None:
                networks.append(current)
            current = Network(ssid=m.group(1).strip() or "<hidden>")
            continue
        if current is None:
            continue
        if (m := re.match(r"^\s*BSSID\s+\d+\s+:\s*(.+)$", line)):
            current.bssid = m.group(1).strip()
        elif (m := re.match(r"^\s*Channel\s*:\s*(.+)$", line)):
            current.channel = m.group(1).strip()
        elif (m := re.match(r"^\s*Signal\s*:\s*(.+)$", line)):
            current.signal = m.group(1).strip()
        elif (m := re.match(r"^\s*Authentication\s*:\s*(.+)$", line)):
            current.security = m.group(1).strip()
    if current is not None:
        networks.append(current)
    return networks


def _scan_macos() -> List[Network]:
    airport = (
        "/System/Library/PrivateFrameworks/Apple80211.framework/"
        "Versions/Current/Resources/airport"
    )
    output = _run([airport, "-s"])
    if not output:
        return []
    networks: List[Network] = []
    lines = output.splitlines()[1:]
    for raw in lines:
        parts = raw.split()
        if len(parts) < 7:
            continue
        networks.append(
            Network(
                ssid=parts[0],
                bssid=parts[1],
                signal=parts[2],
                channel=parts[3],
                security=" ".join(parts[6:]),
                raw=raw,
            )
        )
    return networks


def _scan_linux() -> List[Network]:
    if shutil.which("nmcli"):
        output = _run(
            ["nmcli", "-t", "-f", "SSID,BSSID,CHAN,SIGNAL,SECURITY", "device", "wifi", "list"]
        )
        networks: List[Network] = []
        for raw in output.splitlines():
            cols = raw.split(":")
            if len(cols) < 5:
                continue
            networks.append(
                Network(
                    ssid=cols[0],
                    bssid=":".join(cols[1:7]) if len(cols) >= 11 else cols[1],
                    channel=cols[-3],
                    signal=cols[-2],
                    security=cols[-1],
                    raw=raw,
                )
            )
        return networks

    if shutil.which("iwlist"):
        output = _run(["iwlist", "scan"])
        networks: List[Network] = []
        for cell in re.split(r"Cell \d+ - ", output)[1:]:
            ssid_m = re.search(r'ESSID:"([^"]*)"', cell)
            bssid_m = re.search(r"Address: ([0-9A-Fa-f:]{17})", cell)
            chan_m = re.search(r"Channel:?\s*(\d+)", cell)
            sig_m = re.search(r"Signal level=([-\d]+ dBm)", cell)
            networks.append(
                Network(
                    ssid=ssid_m.group(1) if ssid_m else "<hidden>",
                    bssid=bssid_m.group(1) if bssid_m else "",
                    channel=chan_m.group(1) if chan_m else "",
                    signal=sig_m.group(1) if sig_m else "",
                    security="WPA?" if "WPA" in cell else "OPEN",
                )
            )
        return networks

    return []
