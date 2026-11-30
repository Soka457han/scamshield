"""Open a suspicious link in a Solari cloud browser (not on the user's computer) and look for a
password or card form. The agent only looks: it never clicks, types or downloads."""
from __future__ import annotations

import os
from urllib.parse import urlsplit, urlunsplit

import requests

from ..guard import KillSwitchTripped

API = "https://api.getsolari.com"
CREDENTIAL_FIELDS = ("input[type=password], input[autocomplete*='cc-number'], input[name*='card' i], "
                     "input[id*='card' i], input[placeholder*='card' i], input[name*='cvv' i]")


def safe_url(url: str) -> str | None:
    """Keep scheme://host/path only: query strings often carry tracking IDs that tell the scammer you clicked."""
    parts = urlsplit(url.strip())
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return None
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))


def _headers() -> dict:
    return {"Authorization": f"Bearer {os.environ['SOLARI_API_KEY']}"}


def _create_session(guard) -> dict:
    r = guard.http().post(f"{API}/sessions", json={}, headers=_headers())
    r.raise_for_status()
    return r.json()


def _release(guard, session_id: str) -> None:
    # Cleanup must still run after STOP, so it bypasses the kill-switch check (fixed host, fixed path).
    try:
        requests.delete(f"{API}/sessions/{session_id}", headers=_headers(), timeout=15)
        guard.trace.write("tool", "solari.release", {"session": session_id[:6] + "..."}, event="end")
    except Exception as e:
        guard.trace.write("tool", "solari.release", {"session": session_id[:6] + "..."}, event="error",
                          error=type(e).__name__)  # the error text can carry the session URL


def look(cdp_endpoint: str, url: str) -> tuple[bool, bytes]:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as p:
        browser = p.chromium.connect_over_cdp(cdp_endpoint, timeout=20_000)
        try:
            ctx = browser.contexts[0] if browser.contexts else browser.new_context(accept_downloads=False)
            page = ctx.new_page()
            page.on("download", lambda d: d.cancel())
            page.goto(url, timeout=20_000, wait_until="domcontentloaded")
            page.wait_for_timeout(1500)  # let scripted forms render
            asks = any(frame.locator(CREDENTIAL_FIELDS).count() > 0 for frame in page.frames)
            return asks, page.screenshot()
        finally:
            browser.close()


def inspect_page(url: str, guard, look=look) -> tuple[bool | None, bytes | None]:
    target = safe_url(url)
    if target is None:
        return None, None
    try:
        session = guard.call("solari.session", _create_session, guard, summary={})
    except KillSwitchTripped:
        raise
    except Exception:
        return None, None
    sid, cdp = session.get("sessionId") or session.get("id"), session.get("cdpEndpoint")
    if not sid or not cdp:
        guard.trace.write("tool", "solari.session", {"fields": sorted(session)}, event="error",
                          error="session response missing id or cdpEndpoint")
        if sid:
            _release(guard, sid)
        return None, None
    try:
        return guard.call("solari.inspect", look, cdp, target, summary={"url": target})
    except KillSwitchTripped:
        raise
    except Exception:
        return None, None
    finally:
        _release(guard, sid)
