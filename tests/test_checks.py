import json

from scamshield.checks import akta, keenable, solari

AKTA = "https://api.akta.pro/api/v1/company/search"
KEEN = "https://api.keenable.ai/v1/search"


def test_akta_single_exact_match_returns_registrable_domain(guard, fake_http):
    fake_http({("GET", AKTA): (200, {"data": [{"name": "DHL", "website": "www.dhl.com"},
                                              {"name": "DHL Express Logistics", "website": "dhlexp.io"}]})})
    assert akta.official_domain("dhl", guard) == "dhl.com"


def test_akta_ambiguous_exact_matches_are_unverified(guard, fake_http):
    fake_http({("GET", AKTA): (200, {"data": [{"name": "Canva", "website": "canva.com"},
                                              {"name": "Canva", "website": "canva-prints.net"}]})})
    assert akta.official_domain("Canva", guard) is None


def test_akta_no_exact_match_is_unverified(guard, fake_http):
    fake_http({("GET", AKTA): (200, {"data": [{"name": "Canvas Inc", "website": "canvas.io"}]})})
    assert akta.official_domain("Canva", guard) is None


def test_akta_http_error_is_unknown_not_crash(guard, fake_http):
    fake_http({("GET", AKTA): (500, {"error": "boom"})})
    assert akta.official_domain("DHL", guard) is None


def test_keenable_counts_results_that_mention_scams(guard, fake_http):
    results = [{"title": "dhl-parcel-fee.xyz scam warning", "url": "u1", "snippet": ""},
               {"title": "Is this site legit?", "url": "u2", "snippet": "users report phishing from dhl-parcel-fee.xyz"},
               {"title": "Parcel tracking", "url": "u3", "snippet": "track"},
               {"title": "x", "url": "u4", "snippet": "y"},
               {"title": "z", "url": "u5", "snippet": "w"}]
    fake = fake_http({("POST", KEEN): (200, {"results": results})})
    assert keenable.scam_reports("dhl-parcel-fee.xyz", guard) == 2
    body = json.loads(fake.requests[0].body)
    assert body["query"] == '"dhl-parcel-fee.xyz" scam OR phishing' and body["max_results"] == 5


def test_keenable_rate_limit_is_unknown(guard, fake_http):
    fake_http({("POST", KEEN): (429, {"code": "rate_limit_per_second"})})
    assert keenable.scam_reports("x.test", guard) is None


SESS = "https://api.getsolari.com/sessions"


def test_solari_visits_url_without_query_or_fragment_and_releases(guard, fake_http):
    fake = fake_http({("POST", SESS): (201, {"sessionId": "s1", "cdpEndpoint": "wss://api.getsolari.com/cdp/s1"}),
                      ("DELETE", SESS + "/s1"): (204, b"")})
    seen = {}

    def look(cdp, url):
        seen["url"] = url
        return True, b"PNG"

    assert solari.inspect_page("https://pay.dhl-parcel-fee.xyz/fee?id=abc#x", guard, look=look) == (True, b"PNG")
    assert seen["url"] == "https://pay.dhl-parcel-fee.xyz/fee"
    assert [r.method for r in fake.requests] == ["POST", "DELETE"]
    assert "cdp" not in guard.trace.path.read_text(encoding="utf-8").replace('"[REDACTED]"', "")


def test_solari_failure_returns_unknown_and_still_releases(guard, fake_http):
    fake = fake_http({("POST", SESS): (201, {"sessionId": "s2", "cdpEndpoint": "wss://x"}),
                      ("DELETE", SESS + "/s2"): (204, b"")})

    def look(cdp, url):
        raise TimeoutError("page hung")

    assert solari.inspect_page("https://slow.test/a", guard, look=look) == (None, None)
    assert fake.requests[-1].method == "DELETE"


def test_solari_refuses_non_web_links(guard, fake_http):
    fake = fake_http({})
    assert solari.inspect_page("javascript:alert(1)", guard, look=lambda c, u: (True, b"")) == (None, None)
    assert fake.requests == []
