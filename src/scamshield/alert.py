"""Tell the owner, in plain words, on Telegram. Only the owner's chat; never the email body."""
from __future__ import annotations

import html
import os
import re

from .models import Decision, Email, Signals

HEADLINE = {
    "quarantine": "ScamShield moved a scam out of the inbox",
    "label_review": "ScamShield is not sure about this email. Please look at it before you click anything",
    "label_checked": "ScamShield checked an email",
}


class AlertFailed(Exception):
    pass


_SCHEME = re.compile(r"\bhttp(s?)://", re.I)
_DOMAIN = re.compile(r"(?i)\b((?:[a-z0-9-]+\.)+[a-z]{2,})\b")
# A link, an email address, or a bare domain: each one becomes code text, which Telegram never makes tappable.
_ADDRESS = re.compile(r"(?i)https?://[^\s<>&]+|[\w.+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}|\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b")
CAPTION_MAX = 1000  # Telegram allows 1024 characters in a photo caption


def defang(text: str) -> str:
    """Fallback when Telegram rejects formatting: make every link and domain unclickable (hxxps://evil[.]xyz)."""
    return _DOMAIN.sub(lambda m: m.group(1).replace(".", "[.]"), _SCHEME.sub(r"hxxp\1://", text))


def to_html(text: str) -> str:
    """Scam text can steer the summary, so every address is shown as code: readable, but not a link."""
    return _ADDRESS.sub(lambda m: f"<code>{_SCHEME.sub('', m.group(0))}</code>", html.escape(text, quote=False))


def _fit(text: str, limit: int) -> str:
    """Cut at a line break so the caption never ends mid-address."""
    if len(text) <= limit:
        return text
    return text[:limit].rsplit("\n", 1)[0]


def format_alert(d: Decision, e: Email, s: Signals) -> str:
    summary = s.verdict.summary_for_owner if s.verdict else "The AI check did not finish, so nobody has looked at this one yet."
    lines = [HEADLINE[d.action], "", f"From: {e.sender}", f"Subject: {e.subject}", "", summary, ""]
    lines += [f"- {r}" for r in d.reasons[:4]]
    if d.action == "quarantine":
        lines += ["", "It is in the ScamShield/Quarantine label in Gmail. Move it back if it is real."]
    return "\n".join(lines)


def send_alert(d: Decision, e: Email, s: Signals, guard) -> None:
    api = f"https://api.telegram.org/bot{os.environ['TELEGRAM_BOT_TOKEN']}"
    chat = os.environ["OWNER_TELEGRAM_CHAT_ID"]
    text = format_alert(d, e, s)
    guard.trace.write("outbound", "telegram.send", {"text": text, "photo": bool(s.page_screenshot)})
    http = guard.http()

    def post(body: str, formatted: bool):
        mode = {"parse_mode": "HTML"} if formatted else {}
        if s.page_screenshot:
            return http.post(f"{api}/sendPhoto", data={"chat_id": chat, "caption": body, **mode},
                             files={"photo": ("page.png", s.page_screenshot, "image/png")})
        return http.post(f"{api}/sendMessage", json={"chat_id": chat, "text": body, **mode,
                                                      "link_preview_options": {"is_disabled": True}})

    short = _fit(text, CAPTION_MAX) if s.page_screenshot else text
    r = post(to_html(short), True)
    if r.status_code == 400:  # formatting refused: still send, with every address defanged
        r = post(defang(short), False)
    if r.status_code != 200:
        raise AlertFailed(f"telegram returned {r.status_code}")
