"""Base class shared by every tool wrapper."""
from __future__ import annotations

import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Sequence

from wifiscope.audit_log import log_event


@dataclass
class CrackResult:
    """Outcome of a single crack attempt."""

    tool: str
    cracked: bool
    password: Optional[str]
    elapsed_seconds: float
    stdout: str = ""
    stderr: str = ""
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "tool": self.tool,
            "cracked": self.cracked,
            "password": self.password,
            "elapsed_seconds": round(self.elapsed_seconds, 3),
            "notes": self.notes,
        }


class ToolWrapper:
    """Common interface to every cracker."""

    name: str = "tool"
    binary: str = ""
    description: str = ""
    defenses: List[str] = []
    is_online: bool = False

    def is_available(self) -> bool:
        """Whether the underlying binary is on PATH."""
        return bool(self.binary) and shutil.which(self.binary) is not None

    def version(self) -> str:
        if not self.is_available():
            return "not installed"
        try:
            out = subprocess.run(
                [self.binary, "--version"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            return (out.stdout or out.stderr).splitlines()[0].strip()
        except Exception:
            return "unknown"

    def crack_handshake(
        self,
        capture_path: Path,
        wordlist: Path,
        bssid: Optional[str] = None,
    ) -> CrackResult:
        """Crack a WPA handshake. Override in subclasses that support it."""
        raise NotImplementedError(
            f"{self.name} does not implement WPA handshake cracking"
        )

    def _run(self, cmd: Sequence[str], timeout: Optional[int] = None) -> CrackResult:
        """Helper used by subclasses to invoke their binary uniformly."""
        log_event(
            "tool_invoke",
            {"tool": self.name, "argv": list(cmd)},
        )
        start = time.monotonic()
        try:
            proc = subprocess.run(
                list(cmd),
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
            elapsed = time.monotonic() - start
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=elapsed,
                stdout=proc.stdout or "",
                stderr=proc.stderr or "",
            )
        except FileNotFoundError as exc:
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=time.monotonic() - start,
                notes=[f"binary not found: {exc}"],
            )
        except subprocess.TimeoutExpired:
            return CrackResult(
                tool=self.name,
                cracked=False,
                password=None,
                elapsed_seconds=time.monotonic() - start,
                notes=["timeout"],
            )
