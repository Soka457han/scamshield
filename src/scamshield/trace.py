"""Append-only JSONL audit trail: one file per run, one line per step."""
from __future__ import annotations

import json
import re
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

_SECRET_KEY = re.compile(r"key|token|secret|cdp|authorization|password", re.I)
# Secrets that can hide inside ordinary strings (error messages carry request URLs).
_SECRET_VALUE = re.compile(r"bot\d+:[\w-]{20,}|sk-ant-[\w-]+|slr_live_\w+|keen_\w+|trg_live_\w+|wss://\S+")


def _redact(value):
    if isinstance(value, dict):
        return {k: "[REDACTED]" if _SECRET_KEY.search(str(k)) else _redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_redact(v) for v in value]
    if isinstance(value, str):
        return _SECRET_VALUE.sub("[REDACTED]", value)
    return value


class Trace:
    def __init__(self, directory: Path):
        self.run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / f"run-{self.run_id}.jsonl"
        self._lock = threading.Lock()

    def write(self, step: str, tool: str, data: dict | None = None, **extra) -> dict:
        rec = {"run_id": self.run_id, "ts": datetime.now(timezone.utc).isoformat(), "step": step, "tool": tool,
               "data": _redact(data or {}), **_redact(extra)}
        line = json.dumps(rec, ensure_ascii=False, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as f:
            f.write(line + "\n")
        return rec

    def records(self) -> list[dict]:
        if not self.path.exists():
            return []
        return [json.loads(l) for l in self.path.read_text(encoding="utf-8").splitlines() if l.strip()]
