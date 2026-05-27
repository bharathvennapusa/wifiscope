"""Explicit-authorization gate.

Every cracking action in wifiscope is funnelled through ``require_authorization``.
The function refuses to proceed unless the operator types the literal phrase
``I AM AUTHORIZED`` (or supplies it via ``--authorize`` / env var). The
attestation is then written to the immutable audit log via ``audit_log``.
"""
from __future__ import annotations

import getpass
import os
import socket
import sys
from dataclasses import dataclass
from typing import Optional

from rich.console import Console
from rich.panel import Panel

from wifiscope.audit_log import log_event

CONSOLE = Console()

REQUIRED_PHRASE = "I AM AUTHORIZED"

BANNER = """\
[bold red]wifiscope — AUTHORIZED USE ONLY[/bold red]

You are about to run a tool that performs active password-cracking against
a WiFi network. This is a [bold]criminal offense[/bold] in most jurisdictions
unless one of the following is true:

  1. You [bold]own[/bold] the target network, or
  2. You have [bold]explicit written authorization[/bold] from the owner
     (a signed pen-test scope-of-work, bug-bounty contract, etc.).

Every run of wifiscope writes an immutable entry to [cyan]audit.log[/cyan]
recording you (operator, hostname, target, timestamp, attestation text).
"""


@dataclass(frozen=True)
class Authorization:
    """The successful result of the authorization gate."""

    operator: str
    hostname: str
    target: str
    attestation: str

    def to_dict(self) -> dict:
        return {
            "operator": self.operator,
            "hostname": self.hostname,
            "target": self.target,
            "attestation": self.attestation,
        }


def _operator() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"


def require_authorization(
    target: str,
    *,
    attestation: Optional[str] = None,
    interactive: bool = True,
) -> Authorization:
    """Block the caller until the operator has authorized the run.

    Parameters
    ----------
    target:
        Free-form description of what's being audited (SSID, BSSID, capture
        file path, etc.). Logged verbatim.
    attestation:
        Optional pre-supplied attestation string (e.g. from ``--authorize``
        on the command line or the ``WIFISCOPE_AUTHORIZE`` env var). If it
        contains the required phrase the prompt is skipped.
    interactive:
        When ``False``, the function never prompts and an absent / invalid
        attestation simply raises ``PermissionError``. Useful for tests / CI.
    """
    attestation = attestation or os.environ.get("WIFISCOPE_AUTHORIZE")

    if attestation is None and interactive:
        CONSOLE.print(Panel.fit(BANNER, border_style="red"))
        CONSOLE.print(
            f"[yellow]Target:[/yellow] [bold]{target}[/bold]\n"
            f"[yellow]Type the phrase[/yellow] [bold red]"
            f"{REQUIRED_PHRASE}[/bold red] [yellow]to continue, "
            f"or anything else to abort:[/yellow]"
        )
        try:
            attestation = input("> ").strip()
        except (EOFError, KeyboardInterrupt):
            attestation = ""

    if not attestation or REQUIRED_PHRASE not in attestation.upper():
        log_event(
            "authorization_denied",
            {"target": target, "operator": _operator()},
        )
        CONSOLE.print(
            "[bold red]Authorization not provided. Aborting.[/bold red]"
        )
        if interactive:
            sys.exit(2)
        raise PermissionError("authorization required")

    auth = Authorization(
        operator=_operator(),
        hostname=socket.gethostname(),
        target=target,
        attestation=attestation,
    )
    log_event("authorization_granted", auth.to_dict())
    return auth
