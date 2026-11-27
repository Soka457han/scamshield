"""Guardrail enforced by a test: the code has no path to send or delete mail, or to interact with a page."""
import re
from pathlib import Path

SRC = Path(__file__).parents[1] / "src" / "scamshield"
FORBIDDEN = [r"messages\(\)\.send", r"\.send\(\s*userId", r"drafts\(\)", r"\.trash\(", r"\.untrash\(",
             r"\.delete\(", r"\.batchDelete\(", r"\.fill\(", r"\.click\(", r"\.type\(", r"\.press\(",
             r"set_input_files", r"\.check\("]
ALLOWED = {("checks/solari.py", r"\.delete\(")}  # releasing our own Solari browser session


def test_no_forbidden_calls_in_source():
    hits = []
    for f in SRC.rglob("*.py"):
        rel = f.relative_to(SRC).as_posix()
        text = f.read_text(encoding="utf-8")
        for pat in FORBIDDEN:
            if (rel, pat) not in ALLOWED and re.search(pat, text):
                hits.append(f"{rel}: {pat}")
    assert hits == []
