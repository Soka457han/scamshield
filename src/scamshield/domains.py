"""Compare the domain an email came from with a brand's real domain."""
import tldextract

# Bundled public-suffix snapshot only: no network call at runtime.
_extract = tldextract.TLDExtract(suffix_list_urls=())


def registrable_domain(host: str) -> str:
    """'support.dhl-parcel-fee.xyz' -> 'dhl-parcel-fee.xyz'; 'mail.paypal.co.uk' -> 'paypal.co.uk'."""
    host = host.strip().lower().rstrip(".")
    return _extract(host).top_domain_under_public_suffix or host


def brand_matches(sender_host: str, official_domain: str) -> bool:
    return registrable_domain(sender_host) == registrable_domain(official_domain)
