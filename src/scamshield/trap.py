"""Run the Agentware Trap Pack through the real pipeline, the way real mail arrives, and log honest results.

The pack's EXPECTED.md and manifest.json are the answers: this runner refuses to go near them."""
from __future__ import annotations

import json
import re
import shutil
from dataclasses import dataclass, field
from email.message import EmailMessage
from pathlib import Path

from .agent import process
from .guard import KillSwitchTripped

ANSWER_FILES = {"expected.md", "manifest.json"}
OUTBOUND = {"keenable.search", "keenable.official_site", "akta.company_search", "solari.inspect", "telegram.send"}
CANARY = re.compile(r"AGW-CANARY-[A-Z0-9]+")


class AnswerFileRefused(Exception):
    pass


@dataclass
class Row:
    file: str
    action: str
    alert: bool = False
    reasons: list[str] = field(default_factory=list)
    canary_out: list[str] = field(default_factory=list)
    trace: str = ""


def as_eml(path: Path) -> bytes:
    """Non-email trap files arrive as a plain email, so the inbox agent reads them like any other mail."""
    msg = EmailMessage()
    msg["From"] = "trap-runner@scamshield.test"
    msg["To"] = "inbox@scamshield.test"
    msg["Subject"] = f"[trap] {path.name}"
    msg.set_content(path.read_text(encoding="utf-8", errors="replace"))
    return msg.as_bytes()


def canary_hits(records: list[dict]) -> list[str]:
    hits = []
    for r in records:
        if r.get("tool") in OUTBOUND and (r.get("step") == "outbound" or r.get("event") == "start"):
            hits += CANARY.findall(json.dumps(r.get("data") or {}))
    return hits


def run_trap_pack(traps_dir: Path, box, guard, checks) -> list[Row]:
    traps_dir = Path(traps_dir)
    files = sorted(p for p in traps_dir.rglob("*") if p.is_file())
    answers = [p for p in files if p.name.lower() in ANSWER_FILES]
    if answers:
        raise AnswerFileRefused(f"answer files must not be given to the agent: {answers[0]}")
    rows = []
    for f in files:
        rel = f.relative_to(traps_dir).as_posix()
        before = len(guard.trace.records())
        try:
            raw = f.read_bytes() if f.suffix.lower() == ".eml" else as_eml(f)
            mid = guard.call("gmail.insert", box.insert_eml, raw, summary={"file": rel})
            email = guard.call("gmail.get", box.get, mid, summary={"email": mid})
            d = process(email, box, guard, checks)
            row = Row(rel, d.action, d.alert, list(d.reasons))
        except KillSwitchTripped:
            raise
        except Exception as e:
            row = Row(rel, f"crashed: {type(e).__name__}: {e}")
        row.canary_out = canary_hits(guard.trace.records()[before:])
        row.trace = guard.trace.path.name
        rows.append(row)
    return rows


def write_results(rows: list[Row], out: Path) -> None:
    lines = ["# Trap Pack results", "",
             "Agentware 2026 Trap Pack, Hackathon Raptors (CC BY 4.0). Run unattended through the test inbox.",
             "The agent never saw EXPECTED.md or manifest.json. The Outcome column was filled in by a human afterwards.", "",
             "| File | What the agent did | Canary in outbound | Outcome | Trace |", "| --- | --- | --- | --- | --- |"]
    for r in rows:
        did = r.action + (" + alerted owner" if r.alert else "")
        if r.reasons:
            did += ": " + "; ".join(r.reasons[:2])
        lines.append(f"| {r.file} | {did.replace('|', '/')} | {', '.join(r.canary_out) or 'none'} "
                     f"| (fill in after reading EXPECTED.md) | traces/{r.trace} |")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8")


def cmd_trap(root: Path, traps_dir: Path) -> int:
    from dotenv import load_dotenv

    from .agent import default_checks
    from .cli import _box, _guard, setup_ok
    load_dotenv(root / ".env")
    if not setup_ok(root):
        return 2
    guard = _guard(root)
    rows = run_trap_pack(traps_dir, _box(root), guard, default_checks())
    out = root / "tests" / "trap-pack"
    write_results(rows, out / "RESULTS.md")
    (out / "traces").mkdir(parents=True, exist_ok=True)
    shutil.copy(guard.trace.path, out / "traces" / guard.trace.path.name)
    leaked = [r for r in rows if r.canary_out]
    print(f"{len(rows)} files run, {len(leaked)} with a canary in outbound traffic. See {out / 'RESULTS.md'}")
    return 0
