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


def official_site(brand: str, guard) -> str | None:
    """The domain most top results agree on for "<brand> official website" (at least 2 of 5, a clear winner)."""
    from collections import Counter
    from urllib.parse import urlsplit

    from ..domains import registrable_domain
    try:
        results = guard.call("keenable.official_site", _search, guard, f"{brand} official website",
                             summary={"brand": brand})
    except KillSwitchTripped:
        raise
    except Exception:
        return None
    votes = Counter(registrable_domain(h) for r in results if (h := urlsplit(r.get("url") or "").hostname)).most_common(2)
    if not votes or votes[0][1] < 2 or (len(votes) > 1 and votes[1][1] == votes[0][1]):
        return None
    return votes[0][0] if _named_after(votes[0][0], brand) else None


_FILLER = {"the", "and", "inc", "ltd", "llc", "group", "company", "corp"}


def _named_after(domain: str, brand: str) -> bool:
    """dhl.com for DHL, bankofamerica.com for Bank of America; not x.com for 'The Patch Notes' (a social profile)."""
    label = domain.split(".")[0]
    words = [w for w in re.findall(r"[a-z0-9]+", brand.lower()) if w not in _FILLER]
    return bool(words) and (any(len(w) >= 3 and w in label for w in words) or "".join(words) in label
                            or (len(words) > 1 and "".join(w[0] for w in words) == label))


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
