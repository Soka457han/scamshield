"""One fixed pipeline per email: verdict -> checks -> policy -> one allowlisted action -> alert."""
from __future__ import annotations

from types import SimpleNamespace
from urllib.parse import urlsplit

from .domains import brand_matches
from .guard import KillSwitchTripped
from .models import Email, Signals
from .policy import decide

CHECK_AT = 0.25  # below this, with no brand claimed, skip the paid checks
MAX_LINKS = 2


def default_checks() -> SimpleNamespace:
    from . import alert, classify
    from .checks import akta, keenable, solari
    return SimpleNamespace(classify=classify.classify, official_domain=akta.official_domain,
                           scam_reports=keenable.scam_reports, inspect_page=solari.inspect_page,
                           alert=alert.send_alert)


def _pick_links(email: Email) -> list:
    seen, picked = set(), []
    for link in email.links:
        host = urlsplit(link.url).hostname
        if host and host not in seen and urlsplit(link.url).scheme in ("http", "https"):
            seen.add(host)
            picked.append(link)
    return picked[:MAX_LINKS]


def _combine(values: list) -> bool | None:
    if any(v is True for v in values):
        return True
    if values and all(v is False for v in values):
        return False
    return None


def process(email: Email, box, guard, checks) -> "Decision":
    guard.trace.write("saw", "pipeline", {"email": email.id, "sender": email.sender, "subject": email.subject,
                                          "link_hosts": [urlsplit(l.url).hostname for l in email.links]})
    v = checks.classify(email, guard)
    guard.trace.write("verdict", "claude.classify", {"email": email.id, "verdict": v.model_dump() if v else None})
    s = Signals(verdict=v)
    if v is None:
        s.errors.append("model check failed")

    if v is None or v.scam_likelihood >= CHECK_AT or v.claimed_brand:
        if v and v.claimed_brand and email.sender_domain:
            s.official_domain = checks.official_domain(v.claimed_brand, guard)
            if s.official_domain:
                s.brand_mismatch = not brand_matches(email.sender_domain, s.official_domain)
        if email.sender_domain:
            s.scam_reports = checks.scam_reports(email.sender_domain, guard)
        links = _pick_links(email)
        if links:
            pages = guard.map("solari.page", lambda l: checks.inspect_page(l.url, guard), links,
                              summary_of=lambda l: {"host": urlsplit(l.url).hostname})
            s.page_asks_credentials = _combine([asks for asks, _ in pages])
            s.page_screenshot = next((png for asks, png in pages if asks and png), None) or \
                next((png for _, png in pages if png), None)

    guard.trace.write("signals", "pipeline", {"email": email.id, "brand_mismatch": s.brand_mismatch,
                                              "official_domain": s.official_domain, "scam_reports": s.scam_reports,
                                              "page_asks_credentials": s.page_asks_credentials,
                                              "has_screenshot": s.page_screenshot is not None, "errors": s.errors})
    d = decide(s)
    guard.trace.write("decided", "policy", {"email": email.id, "action": d.action, "alert": d.alert,
                                            "reasons": list(d.reasons)})
    guard.call("gmail.apply", box.apply, email.id, d.action, summary={"email": email.id, "action": d.action})
    if d.alert:
        try:
            guard.call("telegram.alert", checks.alert, d, email, s, guard, summary={"email": email.id})
        except KillSwitchTripped:
            raise
        except Exception:
            pass  # traced by guard; the email is already labelled, so the owner still sees it in Gmail
    guard.trace.write("acted", "pipeline", {"email": email.id, "action": d.action})
    return d


def run_once(box, guard, checks) -> int:
    done = 0
    for mid in guard.call("gmail.list_new", box.list_new, summary={}):
        try:
            email = guard.call("gmail.get", box.get, mid, summary={"email": mid})
            process(email, box, guard, checks)
            done += 1
        except KillSwitchTripped:
            raise
        except Exception:
            continue  # traced; one bad email must not stop the others
    return done
