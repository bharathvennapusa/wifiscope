"""Render the audit log into a human-readable Markdown report."""
from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Iterable, Mapping

from wifiscope.audit_log import read_events
from wifiscope.tools import ALL_TOOLS


def render_markdown(events: Iterable[Mapping] | None = None) -> str:
    events = list(events) if events is not None else list(read_events())
    counter = Counter(e["event"] for e in events)

    lines: list[str] = []
    lines.append("# wifiscope audit report\n")
    lines.append(f"**Total events logged:** {len(events)}\n")

    lines.append("\n## Event summary\n")
    if counter:
        lines.append("| Event | Count |")
        lines.append("|-------|-------|")
        for name, count in counter.most_common():
            lines.append(f"| `{name}` | {count} |")
    else:
        lines.append("_No events have been logged yet._")

    auth_events = [e for e in events if e["event"] == "authorization_granted"]
    if auth_events:
        lines.append("\n## Authorizations granted\n")
        lines.append("| Timestamp | Operator | Host | Target |")
        lines.append("|-----------|----------|------|--------|")
        for e in auth_events:
            p = e.get("payload", {})
            lines.append(
                f"| {e['ts']} | {p.get('operator','?')} | "
                f"{p.get('hostname','?')} | {p.get('target','?')} |"
            )

    crack_events = [e for e in events if e["event"] == "crack_result"]
    if crack_events:
        lines.append("\n## Crack results\n")
        lines.append("| Timestamp | Tool | Cracked | Elapsed (s) | Password |")
        lines.append("|-----------|------|---------|-------------|----------|")
        for e in crack_events:
            p = e.get("payload", {})
            password = "—" if not p.get("cracked") else f"`{p.get('password','')}`"
            lines.append(
                f"| {e['ts']} | {p.get('tool','?')} | "
                f"{'YES' if p.get('cracked') else 'no'} | "
                f"{p.get('elapsed_seconds','?')} | {password} |"
            )

    lines.append("\n## Defenses (per the Rippling article)\n")
    for cls in ALL_TOOLS:
        tool = cls()
        lines.append(f"\n### {tool.name}\n")
        lines.append(f"_{tool.description}_\n")
        for d in tool.defenses:
            lines.append(f"- {d}")

    return "\n".join(lines) + "\n"


def write_markdown(path: Path | str = "audit-report.md") -> Path:
    out = Path(path)
    out.write_text(render_markdown(), encoding="utf-8")
    return out
