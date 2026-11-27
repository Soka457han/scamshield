"""Scam-report search: does the web already know this sender domain as a scam? (Keenable)"""
from __future__ import annotations

import os
import re

from ..guard import KillSwitchTripped

SEARCH = "https://api.keenable.ai/v1/search"
_REPORT = re.compile(r"scam|phish|fraud", re.I)


def _search(guard, query: str) -> list[dict]:
    r = guard.http().post(SEARCH, json={"query": query, "max_results": 5},
                          headers={"X-API-Key": os.environ["KEENABLE_API_KEY"]})
    r.raise_for_status()
    return r.json().get("results") or []


def scam_reports(sender_domain: str, guard) -> int | None:
    """Only the domain leaves the machine, never any email text."""
    query = f'"{sender_domain}" scam OR phishing'
    try:
        results = guard.call("keenable.search", _search, guard, query, summary={"query": query})
    except KillSwitchTripped:
        raise
    except Exception:
        return None
    # Count a result only if it names this exact domain AND talks about scams
    # (generic "is anything a scam?" checker pages exist for every domain).
    domain = sender_domain.lower()
    hits = 0
    for r in results:
        text = f"{r.get('title', '')} {r.get('snippet', '')}"
        if domain in text.lower() and _REPORT.search(text):
            hits += 1
    return hits
