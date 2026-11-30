from types import SimpleNamespace

import pytest

from scamshield.agent import process, run_once
from scamshield.models import Email, Link, Verdict


def verdict(score, brand=None):
    return Verdict(scam_likelihood=score, claimed_brand=brand, reasons=["r"], injection_detected=False, summary_for_owner="s")


DHL = Email(id="m1", sender="DHL <support@dhl-parcel-fee.xyz>", sender_domain="dhl-parcel-fee.xyz", subject="Parcel held",
            body_text="pay", links=(Link("https://pay.dhl-parcel-fee.xyz/fee?id=9", "Pay"), Link("https://pay.dhl-parcel-fee.xyz/x", "again")))
PLAIN = Email(id="m2", sender="mom@family.test", sender_domain="family.test", subject="Dinner?", body_text="7pm?", links=())


class Box:
    def __init__(self, emails=()):
        self.applied, self.emails = [], {e.id: e for e in emails}

    def apply(self, mid, action):
        self.applied.append((mid, action))

    def list_new(self, max=20):
        return list(self.emails)

    def get(self, mid):
        if mid == "boom":
            raise RuntimeError("gmail hiccup")
        return self.emails[mid]


def make_checks(v, official="dhl.com", reports=2, page=(True, b"PNG")):
    calls = SimpleNamespace(alerts=[], pages=[], akta=[], keen=[])
    ns = SimpleNamespace(
        classify=lambda e, g: v,
        official_domains=lambda b, g: calls.akta.append(b) or ((official,) if official else ()),
        scam_reports=lambda d, g: calls.keen.append(d) or reports,
        inspect_page=lambda u, g: calls.pages.append(u) or page,
        alert=lambda d, e, s, g: calls.alerts.append(d))
    return ns, calls


def test_fake_dhl_fee_is_quarantined_and_owner_alerted(guard):
    box = Box()
    checks, calls = make_checks(verdict(0.6, "DHL"))
    d = process(DHL, box, guard, checks)
    assert d.action == "quarantine"
    assert box.applied == [("m1", "quarantine")]
    assert len(calls.alerts) == 1
    steps = [r["step"] for r in guard.trace.records()]
    for step in ("saw", "verdict", "signals", "decided", "acted"):
        assert step in steps


def test_email_without_links_or_brand_finishes_with_unknown_signals(guard):
    box = Box()
    checks, calls = make_checks(verdict(0.3))
    d = process(PLAIN, box, guard, checks)
    assert calls.pages == [] and calls.akta == []
    assert d.action in ("label_checked", "label_review")
    signals = next(r for r in guard.trace.records() if r["step"] == "signals")["data"]
    assert signals["brand_mismatch"] is None and signals["page_asks_credentials"] is None


def test_clearly_safe_email_skips_the_cloud_browser(guard):
    # Free checks always run (the model must not switch them off); the paid page check needs a red flag.
    checks, calls = make_checks(verdict(0.05), official=None, reports=0)
    process(DHL, Box(), guard, checks)
    assert calls.pages == [] and calls.keen == ["dhl-parcel-fee.xyz"]


def test_failed_model_check_still_runs_checks_and_alerts(guard):
    box = Box()
    checks, calls = make_checks(None)
    d = process(DHL, box, guard, checks)
    assert d.action in ("label_review", "quarantine") and len(calls.alerts) == 1
    assert calls.keen == ["dhl-parcel-fee.xyz"]


def test_alert_failure_is_traced_and_does_not_undo_the_quarantine(guard):
    box = Box()
    checks, _ = make_checks(verdict(0.95, "DHL"))
    checks.alert = lambda d, e, s, g: (_ for _ in ()).throw(RuntimeError("telegram down"))
    process(DHL, box, guard, checks)
    assert box.applied == [("m1", "quarantine")]
    assert any(r.get("event") == "error" and r["tool"] == "telegram.alert" for r in guard.trace.records())


def test_run_once_keeps_going_after_one_email_fails(guard):
    box = Box([PLAIN])
    box.emails = {"boom": None, "m2": PLAIN}
    checks, _ = make_checks(verdict(0.1))
    run_once(box, guard, checks)
    assert box.applied == [("boom", "label_review"), ("m2", "label_checked")]


def test_no_gmail_change_after_kill_switch(guard):
    from scamshield.guard import KillSwitchTripped
    box = Box()
    checks, _ = make_checks(verdict(0.95, "DHL"))
    original = checks.classify
    checks.classify = lambda e, g: (guard.stop_file.touch(), original(e, g))[1]
    with pytest.raises(KillSwitchTripped):
        process(DHL, box, guard, checks)
    assert box.applied == []
