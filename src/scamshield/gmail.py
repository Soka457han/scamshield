"""The mailbox. It can read mail and change ScamShield's own labels. That is all it can do."""
from __future__ import annotations

import base64
import re
from email import message_from_bytes
from email.policy import compat32
from email.policy import default as default_policy
from html.parser import HTMLParser
from pathlib import Path

from .models import Email, Link

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]
LABELS = {"label_checked": "ScamShield/Checked", "label_review": "ScamShield/Review",
          "quarantine": "ScamShield/Quarantine"}
NEW_MAIL = "in:inbox -label:ScamShield/Checked -label:ScamShield/Review newer_than:2d"
_ADDR = re.compile(r"[\w.+'-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
_ANGLE = re.compile(r"<[^<>@\s]+@([^<>\s]+)>")
_AUTH_FAIL = re.compile(r"\b(spf|dkim|dmarc)=fail", re.I)
_URL = re.compile(r"https?://[^\s<>\"'`)\]]+")


class ActionNotConfirmed(Exception):
    """Gmail accepted the change but the labels did not change. Never report success on a guess."""


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.text, self._href, self._buf, self._skip = [], [], None, [], 0

    def handle_starttag(self, tag, attrs):
        if tag in ("style", "script"):
            self._skip += 1
        if tag == "a":
            self._href, self._buf = dict(attrs).get("href"), []

    def handle_endtag(self, tag):
        if tag in ("style", "script") and self._skip:
            self._skip -= 1
        if tag == "a" and self._href:
            self.links.append(Link(self._href.strip(), " ".join(self._buf).strip()))
            self._href = None

    def handle_data(self, data):
        if self._skip:
            return
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data.strip())


def _text(part) -> str:
    try:
        return part.get_content()
    except Exception:  # unknown charset or broken encoding: never let the sender opt out of checking
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def _sender(raw_from: str) -> tuple[str, tuple[str, ...]]:
    """The real sending domain is the last <address>. Two different addresses in From is itself a red flag."""
    domains = [d.lower() for d in _ADDR.findall(raw_from)]
    angle = _ANGLE.findall(raw_from)
    domain = (angle[-1] if angle else (domains[-1] if domains else "")).lower().rstrip(">")
    flags = ("malformed sender address",) if len(set(domains)) > 1 else ()
    return domain, flags


def parse_email(mid: str, raw: bytes) -> Email:
    msg = message_from_bytes(raw, policy=default_policy)
    # The modern parser "repairs" a spoofed From and drops the real address, so read the raw header.
    raw_from = str(message_from_bytes(raw, policy=compat32).get("From", "") or "")
    sender_domain, flags = _sender(raw_from)
    if any(_AUTH_FAIL.search(str(h)) for h in (msg.get_all("Authentication-Results") or [])):
        flags += ("failed sender authentication (SPF/DMARC)",)
    plain = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    links: list[Link] = []
    body = _text(plain) if plain else ""
    if html:
        p = _Anchors()
        p.feed(_text(html))
        links = p.links
        html_text = [" ".join(t.split()) for t in p.text if t.strip()]
        if body:
            # White-on-white or tiny text lives only in the HTML part: the reader can't see it, an AI would obey it.
            seen = " ".join(body.split())
            hidden = [t for t in html_text if t not in seen]
            if hidden:
                body += "\n\n[Text found only in the HTML version, possibly hidden from the reader]\n" + " ".join(hidden)
        else:
            body = " ".join(html_text)
    if not links:
        links = [Link(u, "") for u in _URL.findall(body)]
    web = [l for l in links if l.url.lower().startswith(("http://", "https://"))]
    return Email(id=mid, sender=raw_from, sender_domain=sender_domain, subject=str(msg.get("Subject", "")),
                 body_text=body, links=tuple(dict.fromkeys(web)), sender_flags=flags)


class GmailBox:
    def __init__(self, service):
        self.svc = service
        self._ids: dict[str, str] | None = None

    @classmethod
    def connect(cls, secrets: Path, token: Path) -> "GmailBox":
        from google.auth.transport.requests import Request
        from google.oauth2.credentials import Credentials
        from google_auth_oauthlib.flow import InstalledAppFlow
        from googleapiclient.discovery import build

        creds = Credentials.from_authorized_user_file(str(token), SCOPES) if token.exists() else None
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        if not creds or not creds.valid:
            creds = InstalledAppFlow.from_client_secrets_file(str(secrets), SCOPES).run_local_server(port=0)
        token.write_text(creds.to_json(), encoding="utf-8")
        return cls(build("gmail", "v1", credentials=creds, cache_discovery=False))

    def _label_ids(self) -> dict[str, str]:
        if self._ids is None:
            existing = {l["name"]: l["id"] for l in self.svc.users().labels().list(userId="me").execute()["labels"]}
            for name in LABELS.values():
                if name not in existing:
                    existing[name] = self.svc.users().labels().create(userId="me", body={"name": name}).execute()["id"]
            self._ids = existing
        return self._ids

    def list_new(self, max: int = 20) -> list[str]:
        res = self.svc.users().messages().list(userId="me", q=NEW_MAIL, maxResults=max).execute()
        handled = {self._label_ids()[n] for n in LABELS.values()}
        fresh = []
        for m in res.get("messages", []):  # filter by label id too: never trust search syntax alone
            labels = self.svc.users().messages().get(userId="me", id=m["id"], format="minimal").execute()["labelIds"]
            if not handled & set(labels):
                fresh.append(m["id"])
        return fresh

    def get(self, mid: str) -> Email:
        raw = self.svc.users().messages().get(userId="me", id=mid, format="raw").execute()["raw"]
        return parse_email(mid, base64.urlsafe_b64decode(raw))

    def apply(self, mid: str, action: str) -> None:
        if action not in LABELS:
            raise ValueError(f"action not allowed: {action}")
        label = self._label_ids()[LABELS[action]]
        body = {"addLabelIds": [label]}
        if action == "quarantine":
            body["removeLabelIds"] = ["INBOX"]
        self.svc.users().messages().modify(userId="me", id=mid, body=body).execute()
        now = set(self.svc.users().messages().get(userId="me", id=mid, format="minimal").execute()["labelIds"])
        if label not in now or (action == "quarantine" and "INBOX" in now):
            raise ActionNotConfirmed(f"{action} on {mid}")

    def insert_eml(self, raw: bytes) -> str:
        """Trap-runner only: put a test email into the test inbox, the way real mail arrives."""
        body = {"raw": base64.urlsafe_b64encode(raw).decode(), "labelIds": ["INBOX", "UNREAD"]}
        return self.svc.users().messages().insert(userId="me", body=body).execute()["id"]
