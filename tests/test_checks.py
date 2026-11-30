import json

from scamshield.checks import akta, keenable, solari

AKTA = "https://api.akta.pro/api/v1/company/search"
KEEN = "https://api.keenable.ai/v1/search"


def test_akta_keeps_well_known_matches_best_rank_first(guard, fake_http):
    fake_http({("GET", AKTA): (200, {"data": [
        {"name": "Apple", "website": "https://www.apple.com.mx", "akta_rank": 15946},
        {"name": "Apple Inc.", "website": "https://www.apple.com", "akta_rank": 105},
        {"name": "Apple Hospitality REIT", "website": "applehospitalityreit.com", "akta_rank": 4035},
        {"name": "Applebee", "website": "applebees.com", "akta_rank": 900}]})})
    assert akta.known_domains("Apple", guard) == ["apple.com", "apple.com.mx"]


def test_akta_parent_and_glued_names_match(guard, fake_http):
    fake_http({("GET", AKTA): (200, {"data": [{"name": "Microsoft", "website": "microsoft.com", "akta_rank": 1},
                                              {"name": "Amazonprime", "website": "amazon.com", "akta_rank": 14999}]})})
    assert akta.known_domains("Microsoft 365", guard) == ["microsoft.com"]
    assert akta.known_domains("Amazon Prime", guard) == ["amazon.com"]


def test_akta_obscure_namesake_is_ignored(guard, fake_http):
    # live data: "Facebook" -> a Shopify store at rank 88k; "Coinbase" must not lose its "co"
    fake_http({("GET", AKTA): (200, {"data": [{"name": "facebook", "website": "x.myshopify.com", "akta_rank": 88592},
                                              {"name": "Coinbase", "website": "coinbase.com", "akta_rank": 6}]})})
    assert akta.known_domains("Facebook", guard) == []
    assert akta.known_domains("Coinbase", guard) == ["coinbase.com"]


def test_akta_http_error_is_unknown_not_crash(guard, fake_http):
    fake_http({("GET", AKTA): (500, {"error": "boom"})})
    assert akta.known_domains("DHL", guard) == []


def test_keenable_official_site_needs_a_clear_majority(guard, fake_http):
    urls = ["https://www.dhl.com/", "https://dhl.com/track", "https://www.dhl.com/de", "https://wiki.test/DHL", "https://x.test"]
    fake = fake_http({("POST", KEEN): (200, {"results": [{"url": u} for u in urls]})})
    assert keenable.official_site("DHL", guard) == "dhl.com"
    assert json.loads(fake.requests[0].body)["query"] == "DHL official website"


def test_keenable_official_site_tie_or_noise_is_unknown(guard, fake_http):
    fake_http({("POST", KEEN): (200, {"results": [{"url": "https://a.test"}, {"url": "https://a.test/x"},
                                                  {"url": "https://b.test"}, {"url": "https://b.test/y"}]})})
    assert keenable.official_site("X", guard) is None


def test_brand_combines_web_vote_and_akta(guard, monkeypatch):
    from scamshield.checks import brand
    monkeypatch.setattr(keenable, "official_site", lambda b, g: "dhl.com")
    monkeypatch.setattr(akta, "known_domains", lambda b, g: ["dhl.de", "dhl.com"])
    assert brand.official_domains("DHL", guard) == ("dhl.com", "dhl.de")
    monkeypatch.setattr(keenable, "official_site", lambda b, g: None)
    monkeypatch.setattr(akta, "known_domains", lambda b, g: [])
    assert brand.official_domains("Nobody", guard) == ()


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
