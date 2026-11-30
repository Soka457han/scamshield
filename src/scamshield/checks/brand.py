"""A brand's real domains, from two independent sources: akta's company database and a Keenable web vote."""
from __future__ import annotations

from . import akta, keenable


def official_domains(brand: str, guard) -> tuple[str, ...]:
    """Display domain first. Empty means unverified: no mismatch is claimed."""
    web = keenable.official_site(brand, guard)
    return tuple(dict.fromkeys(([web] if web else []) + akta.known_domains(brand, guard)))
