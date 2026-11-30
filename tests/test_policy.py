from scamshield.models import Signals, Verdict
from scamshield.policy import decide


def v(score, injection=False, brand=None):
    return Verdict(scam_likelihood=score, claimed_brand=brand, reasons=["model reason"],
                   injection_detected=injection, summary_for_owner="summary")


def test_very_likely_scam_is_quarantined_with_alert():
    d = decide(Signals(verdict=v(0.9)))
    assert d.action == "quarantine" and d.alert


def test_medium_score_plus_two_corroborating_signals_is_quarantined():
    d = decide(Signals(verdict=v(0.6), brand_mismatch=True, page_asks_credentials=True))
    assert d.action == "quarantine"


def test_injection_that_zeroes_the_score_cannot_hide_hard_evidence():
    d = decide(Signals(verdict=v(0.0), brand_mismatch=True, page_asks_credentials=True))
    assert d.action in ("label_review", "quarantine") and d.alert
    assert "signals disagree with model" in d.reasons


def test_borderline_score_without_evidence_is_only_reviewed():
    d = decide(Signals(verdict=v(0.55), brand_mismatch=False, page_asks_credentials=None))
    assert d.action == "label_review" and d.alert


def test_low_score_without_evidence_is_checked_silently():
    d = decide(Signals(verdict=v(0.1)))
    assert d.action == "label_checked" and not d.alert


def test_brand_mismatch_alone_on_a_low_score_is_not_flagged():
    # Real brands send newsletters from mailing-service domains; a mismatch alone is not proof.
    d = decide(Signals(verdict=v(0.1, brand="DHL"), brand_mismatch=True))
    assert d.action == "label_checked"


def test_failed_model_check_is_reviewed_never_checked():
    d = decide(Signals(verdict=None, errors=["classify: APITimeoutError"]))
    assert d.action == "label_review" and d.alert
    assert any("could not check" in r for r in d.reasons)


def test_injection_attempt_with_scam_score_is_quarantined():
    d = decide(Signals(verdict=v(0.5, injection=True)))
    assert d.action == "quarantine"
    assert "email tried to instruct the agent" in d.reasons


def test_checked_evidence_comes_before_model_reasons():
    # live run 2026-11-30: four model reasons pushed the real evidence out of the 4-line alert
    d = decide(Signals(verdict=v(0.99, brand="PayPal"), brand_mismatch=True, scam_reports=5))
    assert d.reasons[0].startswith("sender is not the real PayPal") and d.reasons[-1] == "model reason"


def test_scam_reports_about_a_verified_brand_domain_are_not_evidence():
    # Live, 30 Nov: Google's real "Security alert" (no-reply@accounts.google.com) got 5 web results mentioning scams
    d = decide(Signals(verdict=v(0.1, brand="Google"), brand_mismatch=False, official_domain="google.com", scam_reports=5))
    assert d.action == "label_checked" and not d.alert


def test_scam_reports_still_count_when_the_sender_is_not_verified():
    d = decide(Signals(verdict=v(0.6, brand="PayPal"), brand_mismatch=True, official_domain="paypal.com", scam_reports=5))
    assert d.action == "quarantine" and any("5 web results" in r for r in d.reasons)
