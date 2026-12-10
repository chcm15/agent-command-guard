"""Append decisions to a JSON Lines file, masking values that look like secrets."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime
from pathlib import Path

REDACTIONS = (
    (re.compile(r"(?i)\b([A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY)"
                r"[A-Z0-9_]*)=(\S+)"), r"\1=***"),
    (re.compile(r"(?i)(authorization:\s*)[^'\"]+"), r"\1***"),
    (re.compile(r"(?i)(--password[= ])(\S+)"), r"\1***"),
    (re.compile(r"(://[^/\s:@]+:)[^@\s]+@"), r"\1***@"),
)


def redact(text: str) -> str:
    for pattern, replacement in REDACTIONS:
        text = pattern.sub(replacement, text)
    return text


def append_entry(path: str | Path, entry: dict) -> None:
    record = {"ts": datetime.now(UTC).isoformat(timespec="seconds"), **entry}
    if "command" in record:
        record["command"] = redact(str(record["command"]))
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")
