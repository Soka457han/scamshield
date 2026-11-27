"""Brand check: what is the real website of the company an email claims to be from? (akta.pro, free endpoint)"""
from __future__ import annotations

import os

from ..domains import registrable_domain
from ..guard import KillSwitchTripped

SEARCH = "https://api.akta.pro/api/v1/company/search"


def _search(guard, brand: str) -> list[dict]:
    r = guard.http().get(SEARCH, params={"query": brand}, headers={"x-api-key": os.environ["AKTA_API_KEY"]})
    r.raise_for_status()
    return r.json().get("data") or []


def official_domain(brand: str, guard) -> str | None:
    """Only an exact (case-insensitive) name match counts; zero or conflicting matches -> None (unverified)."""
    try:
        results = guard.call("akta.company_search", _search, guard, brand, summary={"brand": brand})
        domains = {registrable_domain(r["website"]) for r in results
                   if (r.get("name") or "").strip().lower() == brand.strip().lower() and r.get("website")}
    except KillSwitchTripped:
        raise
    except Exception:
        return None  # traced by guard; unknown, never a guess
    return domains.pop() if len(domains) == 1 else None
