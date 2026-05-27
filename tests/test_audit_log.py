import json
from pathlib import Path

from wifiscope.audit_log import log_event, read_events


def test_log_and_read_roundtrip(tmp_path: Path):
    log = tmp_path / "audit.log"
    log_event("hello", {"a": 1}, path=log)
    log_event("world", {"b": 2}, path=log)

    events = list(read_events(log))
    assert [e["event"] for e in events] == ["hello", "world"]
    assert events[0]["payload"] == {"a": 1}
    assert events[1]["payload"] == {"b": 2}


def test_log_is_jsonl(tmp_path: Path):
    log = tmp_path / "audit.log"
    log_event("only", {}, path=log)
    line = log.read_text(encoding="utf-8").strip()
    obj = json.loads(line)
    assert obj["event"] == "only"
    assert "ts" in obj
