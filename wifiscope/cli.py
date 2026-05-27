"""Click-based command-line interface for wifiscope."""
from __future__ import annotations

import sys
from pathlib import Path
from typing import Optional

import click
from rich.console import Console
from rich.table import Table

for _stream in (sys.stdout, sys.stderr):
    if hasattr(_stream, "reconfigure"):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

from wifiscope import __version__
from wifiscope.audit_log import log_event
from wifiscope.auth import require_authorization
from wifiscope.report import render_markdown, write_markdown
from wifiscope.scanner import scan
from wifiscope.strength import rate
from wifiscope.tools import (
    ALL_TOOLS,
    Aircrack,
    CrackStation,
    Hashcat,
    JohnTheRipper,
    L0phtCrack,
    Ophcrack,
)

CONSOLE = Console()

ENGINES = {
    "aircrack": Aircrack,
    "hashcat": Hashcat,
    "john": JohnTheRipper,
}


@click.group(
    help=(
        "wifiscope — authorized WiFi password security audit toolkit.\n\n"
        "Use only against networks you own or have explicit written "
        "authorization to test. See README.md for the full notice."
    )
)
@click.version_option(__version__, prog_name="wifiscope")
def main() -> None:
    pass


@main.command()
def doctor() -> None:
    """Show which of the 6 cracker tools are installed on this system."""
    table = Table(title="wifiscope :: tool inventory")
    table.add_column("Tool")
    table.add_column("Available")
    table.add_column("Version / Path")
    table.add_column("Role in WiFi audit")

    for cls in ALL_TOOLS:
        tool = cls()
        available = tool.is_available()
        table.add_row(
            tool.name,
            "[green]yes[/green]" if available else "[red]no[/red]",
            tool.version() if available else "—",
            tool.description,
        )
    CONSOLE.print(table)


@main.command(name="scan")
@click.option("--json", "as_json", is_flag=True, help="Emit JSON instead of a table.")
def scan_cmd(as_json: bool) -> None:
    """Scan for nearby WiFi networks (passive, no cracking)."""
    log_event("scan_start", {})
    networks = scan()
    log_event("scan_complete", {"count": len(networks)})

    if as_json:
        import json as _json

        click.echo(_json.dumps([n.as_dict() for n in networks], indent=2))
        return

    if not networks:
        CONSOLE.print(
            "[yellow]No networks found, or no scanner backend available "
            "for this OS. Use `wifiscope doctor` to see what's installed.[/yellow]"
        )
        return

    table = Table(title=f"WiFi networks ({len(networks)})")
    table.add_column("SSID")
    table.add_column("BSSID")
    table.add_column("Ch.")
    table.add_column("Signal")
    table.add_column("Security")
    for n in networks:
        table.add_row(n.ssid, n.bssid, n.channel, n.signal, n.security)
    CONSOLE.print(table)


@main.command()
@click.option("--bssid", required=True, help="BSSID of the target AP.")
@click.option("--channel", required=True, help="Radio channel of the target AP.")
@click.option(
    "--interface",
    required=True,
    help="Monitor-mode wireless interface (e.g. wlan0mon).",
)
@click.option(
    "--out",
    "out_prefix",
    type=click.Path(path_type=Path),
    default=Path("captures/handshake"),
    show_default=True,
    help="Output prefix for the .cap file.",
)
@click.option(
    "--seconds", type=int, default=60, show_default=True,
    help="How long to listen for the 4-way handshake.",
)
@click.option("--authorize", default=None, help="Pre-supplied attestation.")
def capture(
    bssid: str,
    channel: str,
    interface: str,
    out_prefix: Path,
    seconds: int,
    authorize: Optional[str],
) -> None:
    """Capture a WPA handshake using airodump-ng."""
    require_authorization(
        target=f"capture {bssid}/ch{channel} via {interface}",
        attestation=authorize,
    )
    aircrack = Aircrack()
    if not aircrack.airodump_available():
        CONSOLE.print(
            "[red]airodump-ng not on PATH. Install the aircrack-ng suite first.[/red]"
        )
        sys.exit(1)
    log_event(
        "capture_start",
        {"bssid": bssid, "channel": channel, "interface": interface, "seconds": seconds},
    )
    cap = aircrack.capture_handshake(
        bssid=bssid,
        channel=channel,
        interface=interface,
        out_prefix=out_prefix,
        seconds=seconds,
    )
    log_event("capture_complete", {"path": str(cap)})
    CONSOLE.print(f"[green]capture written to[/green] {cap}")


@main.command()
@click.argument("capture_path", type=click.Path(exists=True, path_type=Path))
@click.option(
    "--wordlist",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Path to the wordlist (e.g. rockyou.txt).",
)
@click.option(
    "--engine",
    type=click.Choice(sorted(ENGINES)),
    default="aircrack",
    show_default=True,
    help="Cracking engine to use.",
)
@click.option("--bssid", default=None, help="Restrict cracking to this BSSID.")
@click.option("--authorize", default=None, help="Pre-supplied attestation.")
def crack(
    capture_path: Path,
    wordlist: Path,
    engine: str,
    bssid: Optional[str],
    authorize: Optional[str],
) -> None:
    """Crack a captured WPA handshake."""
    require_authorization(
        target=f"crack {capture_path} via {engine}",
        attestation=authorize,
    )
    tool = ENGINES[engine]()
    if not tool.is_available():
        CONSOLE.print(f"[red]{tool.name} is not installed on this system.[/red]")
        sys.exit(1)

    log_event(
        "crack_start",
        {"engine": engine, "capture": str(capture_path), "wordlist": str(wordlist)},
    )
    result = tool.crack_handshake(capture_path, wordlist, bssid=bssid)
    log_event("crack_result", result.as_dict())
    _print_crack_result(result)


@main.command()
@click.argument("hash_value")
@click.option(
    "--browser/--no-browser",
    "open_browser",
    default=True,
    show_default=True,
    help="Whether to auto-open the CrackStation page.",
)
@click.option("--authorize", default=None, help="Pre-supplied attestation.")
def lookup(hash_value: str, open_browser: bool, authorize: Optional[str]) -> None:
    """Look an unsalted hash up against CrackStation (web)."""
    require_authorization(
        target=f"crackstation lookup of hash {hash_value[:12]}...",
        attestation=authorize,
    )
    cs = CrackStation()
    result = cs.lookup(hash_value, open_browser=open_browser)
    log_event("crack_result", result.as_dict())
    for note in result.notes:
        CONSOLE.print(f"[cyan]{note}[/cyan]")


@main.command(name="lophtcrack")
@click.option("--authorize", default=None, help="Pre-supplied attestation.")
def lophtcrack_cmd(authorize: Optional[str]) -> None:
    """Launch L0phtCrack (Windows) for manual NTLM/LM auditing."""
    require_authorization(target="launch L0phtCrack", attestation=authorize)
    result = L0phtCrack().launch_gui()
    log_event("crack_result", result.as_dict())
    for note in result.notes:
        CONSOLE.print(f"[cyan]{note}[/cyan]")


@main.command(name="ophcrack")
@click.option(
    "--hash-file",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="pwdump / NTLM hash file.",
)
@click.option(
    "--tables",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Directory containing the rainbow tables.",
)
@click.option("--authorize", default=None, help="Pre-supplied attestation.")
def ophcrack_cmd(hash_file: Path, tables: Path, authorize: Optional[str]) -> None:
    """Crack NTLM hashes with Ophcrack rainbow tables."""
    require_authorization(target=f"ophcrack {hash_file}", attestation=authorize)
    result = Ophcrack().crack_ntlm_file(hash_file, tables)
    log_event("crack_result", result.as_dict())
    _print_crack_result(result)


@main.command()
@click.option("--ssid", required=True, help="SSID of the target network.")
@click.option(
    "--wordlist",
    required=True,
    type=click.Path(exists=True, path_type=Path),
    help="Wordlist to use.",
)
@click.option(
    "--engine",
    type=click.Choice(sorted(ENGINES)),
    default="aircrack",
    show_default=True,
)
@click.option(
    "--capture",
    "capture_file",
    type=click.Path(exists=True, path_type=Path),
    default=None,
    help="Existing handshake capture to use instead of a fresh one.",
)
@click.option(
    "--bssid", default=None, help="Required when capturing a fresh handshake."
)
@click.option(
    "--channel", default=None, help="Required when capturing a fresh handshake."
)
@click.option(
    "--interface", default=None, help="Required when capturing a fresh handshake."
)
@click.option("--authorize", default=None, help="Pre-supplied attestation.")
def audit(
    ssid: str,
    wordlist: Path,
    engine: str,
    capture_file: Optional[Path],
    bssid: Optional[str],
    channel: Optional[str],
    interface: Optional[str],
    authorize: Optional[str],
) -> None:
    """Run the full pipeline: authorize -> capture -> crack -> rate -> report."""
    auth = require_authorization(
        target=f"full audit of SSID '{ssid}'", attestation=authorize
    )

    if capture_file is None:
        if not (bssid and channel and interface):
            CONSOLE.print(
                "[red]No --capture supplied; --bssid, --channel and "
                "--interface are then required to capture a fresh "
                "handshake.[/red]"
            )
            sys.exit(1)
        aircrack = Aircrack()
        log_event("capture_start", {"ssid": ssid, "bssid": bssid})
        capture_file = aircrack.capture_handshake(
            bssid=bssid,
            channel=channel,
            interface=interface,
            out_prefix=Path("captures") / ssid.replace(" ", "_"),
        )
        log_event("capture_complete", {"path": str(capture_file)})

    tool = ENGINES[engine]()
    if not tool.is_available():
        CONSOLE.print(f"[red]{tool.name} is not installed on this system.[/red]")
        sys.exit(1)

    log_event(
        "crack_start",
        {"engine": engine, "capture": str(capture_file), "wordlist": str(wordlist), "ssid": ssid},
    )
    result = tool.crack_handshake(capture_file, wordlist, bssid=bssid)
    log_event("crack_result", result.as_dict())
    _print_crack_result(result)

    rating = rate(
        cracked=result.cracked,
        elapsed_seconds=result.elapsed_seconds,
        password=result.password,
    )
    log_event(
        "strength_rating",
        {"verdict": rating.verdict.value, "summary": rating.summary, "ssid": ssid},
    )
    CONSOLE.rule(f"verdict: [bold]{rating.verdict.value}[/bold]")
    CONSOLE.print(rating.summary)
    CONSOLE.print(f"[green]Recommendation:[/green] {rating.recommendation}")

    out = write_markdown("audit-report.md")
    CONSOLE.print(f"[cyan]Report written to {out}[/cyan]")
    log_event("audit_complete", {"ssid": ssid, "operator": auth.operator})


@main.command()
@click.option(
    "--out",
    type=click.Path(path_type=Path),
    default=Path("audit-report.md"),
    show_default=True,
)
def report(out: Path) -> None:
    """Render the audit log into a Markdown report."""
    rendered = render_markdown()
    out.write_text(rendered, encoding="utf-8")
    CONSOLE.print(f"[green]Report written to[/green] {out}")


def _print_crack_result(result) -> None:
    if result.cracked:
        CONSOLE.print(
            f"[bold red]CRACKED[/bold red] in {result.elapsed_seconds:.1f}s "
            f"by {result.tool}: [bold]{result.password}[/bold]"
        )
    else:
        CONSOLE.print(
            f"[green]not cracked[/green] by {result.tool} "
            f"after {result.elapsed_seconds:.1f}s"
        )
    for note in result.notes:
        CONSOLE.print(f"  [dim]{note}[/dim]")


if __name__ == "__main__":
    main()
