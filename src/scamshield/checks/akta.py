"""Brand check: which websites does akta.pro list for the company an email claims to be from? (free endpoint)"""
from __future__ import annotations

import os
import re

from ..domains import registrable_domain
from ..guard import KillSwitchTripped

SEARCH = "https://api.akta.pro/api/v1/company/search"
# Beyond this rank akta's matches are mostly obscure namesakes (live: "Facebook" -> a Shopify store, rank 88k).
RANK_MAX = 50_000
_SUFFIX = re.compile(r"\b(inc|llc|ltd|limited|plc|corp|corporation|co|company|group|gmbh|ag|sa)\b\.?", re.I)


def _tokens(name: str) -> list[str]:
    """'Apple Inc.' -> ['apple']; 'Microsoft 365' -> ['microsoft', '365']."""
    return re.findall(r"[a-z0-9]+", _SUFFIX.sub(" ", name.lower()))


def _same_company(listed: str, brand: str) -> bool:
    """Exact after cleanup, glued ('Amazonprime' = 'Amazon Prime'), or the parent ('Microsoft' for 'Microsoft 365')."""
    a, b = _tokens(listed), _tokens(brand)
    return bool(a) and (a == b or "".join(a) == "".join(b) or b[:len(a)] == a)


def _search(guard, brand: str) -> list[dict]:
    r = guard.http().get(SEARCH, params={"query": brand}, headers={"x-api-key": os.environ["AKTA_API_KEY"]})
    r.raise_for_status()
    return r.json().get("data") or []


def known_domains(brand: str, guard) -> list[str]:
    """The brand's domains, best-known first. [] means akta can't vouch for any, never a guess."""
    try:
        results = guard.call("akta.company_search", _search, guard, brand, summary={"brand": brand})
    except KillSwitchTripped:
        raise
    except Exception:
        return []  # traced by guard
    hits = sorted((r.get("akta_rank") or RANK_MAX + 1, registrable_domain(r["website"])) for r in results
                  if r.get("website") and _same_company(r.get("name") or "", brand))
    return list(dict.fromkeys(d for rank, d in hits if rank <= RANK_MAX))
