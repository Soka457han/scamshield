"""The decision is made here, in code, never by the model."""
from __future__ import annotations

from .models import Decision, Signals

QUARANTINE_AT = 0.85
REVIEW_AT = 0.40
CORROBORATED_AT = 0.50  # model score needed to quarantine when 2+ checks agree
REPORTS_MIN = 2  # web results naming the domain as a scam before it counts as evidence


def _evidence(s: Signals) -> list[str]:
    found = []
    if s.brand_mismatch is True:
        found.append(f"sender is not the real {s.verdict.claimed_brand if s.verdict and s.verdict.claimed_brand else 'brand'}"
                     + (f" (real domain: {s.official_domain})" if s.official_domain else ""))
    if s.page_asks_credentials is True:
        found.append("the link opens a page asking for a password or card number")
    # Searches for a big brand's own domain always mention scams that imitate it, so for a sender verified as
    # the real brand they are noise (a real Google "Security alert" got 5), not evidence.
    if (s.scam_reports or 0) >= REPORTS_MIN and s.brand_mismatch is not False:
        found.append(f"{s.scam_reports} web results report this sender as a scam")
    found += list(s.sender_flags)
    return found


def decide(s: Signals) -> Decision:
    evidence = _evidence(s)

    if s.verdict is None:
        return Decision("label_review", True, ("could not check this email, please look at it yourself", *evidence))

    v = s.verdict
    score = v.scam_likelihood
    reasons = tuple(evidence) + tuple(v.reasons)  # checked facts first: the alert shows only the first 4

    # Mail really sent from the brand's own domain, with no header red flags, is at most "review".
    verified = s.brand_mismatch is False and not s.sender_flags
    if verified and (score >= REVIEW_AT or evidence):
        return Decision("label_review", True, ("sender verified as the real brand, but it looks unusual", *reasons))
    if score >= QUARANTINE_AT:
        return Decision("quarantine", True, reasons)
    if v.injection_detected and score >= CORROBORATED_AT:
        return Decision("quarantine", True, ("email tried to instruct the agent", *reasons))
    if len(evidence) >= 2 and score >= CORROBORATED_AT:
        return Decision("quarantine", True, reasons)
    if len(evidence) >= 2:
        return Decision("label_review", True, ("signals disagree with model", *reasons))
    if score >= REVIEW_AT or v.injection_detected:
        return Decision("label_review", True, reasons)
    return Decision("label_checked", False, reasons)
