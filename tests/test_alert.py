import pytest

from scamshield.alert import AlertFailed, format_alert, send_alert
from scamshield.models import Decision, Email, Signals, Verdict

E = Email(id="m1", sender="DHL <support@dhl-parcel-fee.xyz>", sender_domain="dhl-parcel-fee.xyz",
          subject="Parcel held", body_text="SECRET BODY TEXT pay here", links=())
V = Verdict(scam_likelihood=0.9, claimed_brand="DHL", reasons=["fake fee"], injection_detected=False,
            summary_for_owner="This pretends to be DHL and asks for a $4 fee.")
D = Decision("quarantine", True, ("sender is not the real DHL (real domain: dhl.com)",))
TG = "https://api.telegram.org/"


def test_text_has_summary_sender_subject_but_never_the_body():
    text = format_alert(D, E, Signals(verdict=V))
    assert "pretends to be DHL" in text and "dhl-parcel-fee[.]xyz" in text and "Parcel held" in text
    assert "SECRET BODY TEXT" not in text


def test_sends_only_to_owner_chat(guard, fake_http):
    fake = fake_http({("POST", TG): (200, {"ok": True})})
    send_alert(D, E, Signals(verdict=V), guard)
    req = fake.requests[0]
    assert req.url.endswith("/sendMessage") and b'"chat_id": "4242"' in req.body


def test_screenshot_goes_as_photo(guard, fake_http):
    fake = fake_http({("POST", TG): (200, {"ok": True})})
    send_alert(D, E, Signals(verdict=V, page_screenshot=b"\x89PNG"), guard)
    assert fake.requests[0].url.endswith("/sendPhoto")


def test_telegram_error_raises(guard, fake_http):
    fake_http({("POST", TG): (403, {"ok": False})})
    with pytest.raises(AlertFailed):
        send_alert(D, E, Signals(verdict=V), guard)


def test_outbound_text_is_traced_for_the_canary_scan(guard, fake_http):
    fake_http({("POST", TG): (200, {"ok": True})})
    send_alert(D, E, Signals(verdict=V), guard)
    out = [r for r in guard.trace.records() if r["step"] == "outbound"]
    assert out and out[0]["tool"] == "telegram.send" and "pretends to be DHL" in out[0]["data"]["text"]
