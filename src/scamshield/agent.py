"""One fixed pipeline per email: verdict -> checks -> policy -> one allowlisted action -> alert."""
from __future__ import annotations

import re
import time
from email.utils import parseaddr
from types import SimpleNamespace
from urllib.parse import urlsplit

from .domains import brand_matches, registrable_domain
from .guard import KillSwitchTripped
from .models import Decision, Email, Signals
from .policy import REPORTS_MIN, decide

CHECK_AT = 0.25  # model score at which the cloud-browser page check runs even without other red flags
MAX_LINKS = 2
# Opening these can act for the reader (unsubscribe, opt out), so they are never visited.
_ACTION_LINK = re.compile(r"unsubscribe|opt[-_ ]?out|email[-_ ]?preferences|manage[-_ ]?subscription", re.I)


def default_checks() -> SimpleNamespace:
    from . import alert, classify
    from .checks import brand, keenable, solari
    return SimpleNamespace(classify=classify.classify, official_domains=brand.official_domains,
                           scam_reports=keenable.scam_reports, inspect_page=solari.inspect_page,
                           alert=alert.send_alert)


def _host(url: str) -> str | None:
    try:
        parts = urlsplit(url)
        return parts.hostname if parts.scheme in ("http", "https") else None
    except ValueError:  # e.g. "http://[evil" -- attacker-shaped, just skip it
        return None


def _text_names_other_host(link) -> bool:
    shown = _host(link.text if "://" in link.text else "https://" + link.text.strip()) if "." in link.text else None
    real = _host(link.url)
    return bool(shown and real and registrable_domain(shown) != registrable_domain(real))


def _pick_links(email: Email, official=()) -> list:
    """Links on the brand's real domain are skipped; links whose text shows a different host go first."""
    seen, candidates = set(), []
    for link in email.links:
        host = _host(link.url)
        if not host or host in seen or any(brand_matches(host, o) for o in official or ())                 or _ACTION_LINK.search(link.url) or _ACTION_LINK.search(link.text):
            continue
        seen.add(host)
        candidates.append(link)
    candidates.sort(key=lambda l: not _text_names_other_host(l))
    return candidates[:MAX_LINKS]


def display_name_brand(email: Email) -> str | None:
    name = parseaddr(email.sender)[0].strip().strip('"')
    return name[:60] if name and "@" not in name else None


def _combine(values: list) -> bool | None:
    if any(v is True for v in values):
        return True
    if values and all(v is False for v in values):
        return False
    return None


def process(email: Email, box, guard, checks) -> Decision:
    guard.trace.write("saw", "pipeline", {"email": email.id, "sender": email.sender, "subject": email.subject,
                                          "link_hosts": [_host(l.url) for l in email.links],
                                          "sender_flags": list(email.sender_flags)})
    v = checks.classify(email, guard)
    guard.trace.write("verdict", "llm.classify", {"email": email.id, "verdict": v.model_dump() if v else None})
    s = Signals(verdict=v, sender_flags=email.sender_flags)
    if v is None:
        s.errors.append("model check failed")

    # The cheap checks always run: the model's opinion must not be able to switch them off.
    brand = (v.claimed_brand if v and v.claimed_brand else None) or display_name_brand(email)
    official = ()
    if brand and email.sender_domain:
        official = checks.official_domains(brand, guard)
        if official:
            s.official_domain = official[0]
            s.brand_mismatch = not any(brand_matches(email.sender_domain, o) for o in official)
    if email.sender_domain:
        s.scam_reports = checks.scam_reports(email.sender_domain, guard)

    links = _pick_links(email, official)
    red_flag = (v is None or v.scam_likelihood >= CHECK_AT or v.injection_detected or s.brand_mismatch is True
                or (s.scam_reports or 0) >= REPORTS_MIN or bool(email.sender_flags))
    if links and red_flag and v is not None and v.injection_detected:
        # Links in an email that tries to instruct the agent are the attacker's chosen targets: never open them.
        guard.trace.write("skipped", "solari.page", {"email": email.id, "links": len(links),
                                                     "reason": "email tried to instruct the agent"})
    elif links and red_flag:
        pages = guard.map("solari.page", lambda l: checks.inspect_page(l.url, guard), links,
                          summary_of=lambda l: {"host": _host(l.url)})
        s.page_asks_credentials = _combine([asks for asks, _ in pages])
        s.page_screenshot = next((png for asks, png in pages if asks and png), None) or \
            next((png for _, png in pages if png), None)

    guard.trace.write("signals", "pipeline", {"email": email.id, "brand_checked": brand,
                                              "brand_mismatch": s.brand_mismatch, "official_domain": s.official_domain,
                                              "scam_reports": s.scam_reports,
                                              "page_asks_credentials": s.page_asks_credentials,
                                              "has_screenshot": s.page_screenshot is not None, "errors": s.errors})
    d = decide(s)
    guard.trace.write("decided", "policy", {"email": email.id, "action": d.action, "alert": d.alert,
                                            "reasons": list(d.reasons)})
    guard.call("gmail.apply", box.apply, email.id, d.action, summary={"email": email.id, "action": d.action})
    if d.alert:
        _alert(d, email, s, guard, checks)
    guard.trace.write("acted", "pipeline", {"email": email.id, "action": d.action})
    return d


def _alert(d, email, s, guard, checks) -> None:
    try:
        guard.call("telegram.alert", checks.alert, d, email, s, guard, summary={"email": email.id})
    except KillSwitchTripped:
        raise
    except Exception:
        pass  # traced by guard; the email is already labelled, so the owner still sees it in Gmail


def _fail_safe(mid: str, email: Email | None, box, guard, checks) -> None:
    """Unknown is not safe: an email we could not check is labelled for review and the owner is told."""
    d = Decision("label_review", True, ("could not check this email, please look at it yourself",))
    try:
        guard.call("gmail.apply", box.apply, mid, d.action, summary={"email": mid, "action": d.action})
    except KillSwitchTripped:
        raise
    except Exception:
        pass
    e = email or Email(id=mid, sender="(could not read the sender)", sender_domain="", subject="(could not read)",
                       body_text="")
    _alert(d, e, Signals(verdict=None), guard, checks)


def run_once(box, guard, checks) -> int:
    done = 0
    for mid in guard.call("gmail.list_new", box.list_new, summary={}):
        email = None
        try:
            email = guard.call("gmail.get", box.get, mid, summary={"email": mid})
            process(email, box, guard, checks)
            done += 1
        except KillSwitchTripped:
            raise
        except Exception as e:
            guard.trace.write("failed", "pipeline", {"email": mid}, error=f"{type(e).__name__}: {e}")
            _fail_safe(mid, email, box, guard, checks)
    return done


def run_forever(box, guard, checks, every: int = 60, sleep=time.sleep) -> None:
    """Keep watching until the kill switch is pulled. A network blip is logged, never fatal."""
    while not guard.stopped():
        try:
            n = run_once(box, guard, checks)
            guard.trace.write("loop", "pipeline", {"checked": n})
        except KillSwitchTripped:
            break
        except Exception as e:
            guard.trace.write("loop_error", "pipeline", {}, error=f"{type(e).__name__}: {e}")
        for _ in range(max(every, 0)):
            if guard.stopped():
                break
            sleep(1)
    guard.trace.write("stopped", "killswitch", {"reason": "STOP file"})
