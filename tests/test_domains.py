from scamshield.domains import brand_matches, registrable_domain


def test_registrable_domain_strips_subdomains():
    assert registrable_domain("support.dhl-parcel-fee.xyz") == "dhl-parcel-fee.xyz"


def test_registrable_domain_handles_multi_part_suffix():
    assert registrable_domain("mail.paypal.co.uk") == "paypal.co.uk"


def test_brand_matches_same_domain():
    assert brand_matches("dhl.com", "dhl.com") is True


def test_brand_matches_rejects_lookalike():
    assert brand_matches("dhl-parcel-fee.xyz", "dhl.com") is False


def test_brand_matches_accepts_subdomain_of_official():
    assert brand_matches("em.dhl.com", "dhl.com") is True
