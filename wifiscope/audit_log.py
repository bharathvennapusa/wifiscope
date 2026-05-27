"""Append-only JSONL audit logger.

Every meaningful action in wifiscope (authorization grant/deny, scan, capture,
crack attempt, crack result) goes through ``log_event`` so that an after-the-
fact reviewer can reconstruct what was done, by whom, against what, when.

The log is intentionally simple — one JSON object per line, append-only — so
it can be tail'd, grep'd, and piped through ``jq``.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable

DEFAULT_LOG_PATH = Path(
    os.environ.get("WIFISCOPE_AUDIT_LOG", "audit.log")
).resolve()


def log_event(
    event: str,
    payload: Dict[str, Any] | None = None,
    *,
    path: Path | str | None = None,
) -> Dict[str, Any]:
    """Append one structured event to the audit log."""
    record = {
        "ts": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": event,
        "payload": payload or {},
    }
    target = Path(path) if path else DEFAULT_LOG_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
    return record


def read_events(path: Path | str | None = None) -> Iterable[Dict[str, Any]]:
    """Yield every event ever logged, in chronological order."""
    target = Path(path) if path else DEFAULT_LOG_PATH
    if not target.exists():
        return
    with target.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                yield json.loads(line)
            except json.JSONDecodeError:
                continue
