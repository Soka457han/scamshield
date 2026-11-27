"""The mailbox. It can read mail and change ScamShield's own labels. That is all it can do."""
from __future__ import annotations

import base64
import re
from email import message_from_bytes
from email.policy import default as default_policy
from email.utils import parseaddr
from html.parser import HTMLParser
from pathlib import Path

from .models import Email, Link

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]
LABELS = {"label_checked": "ScamShield/Checked", "label_review": "ScamShield/Review",
          "quarantine": "ScamShield/Quarantine"}
NEW_MAIL = "in:inbox -label:ScamShield/Checked -label:ScamShield/Review newer_than:2d"
_URL = re.compile(r"https?://[^\s<>\"')\]]+")


class ActionNotConfirmed(Exception):
    """Gmail accepted the change but the labels did not change. Never report success on a guess."""


class _Anchors(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.text, self._href, self._buf = [], [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href, self._buf = dict(attrs).get("href"), []

    def handle_endtag(self, tag):
        if tag == "a" and self._href:
            self.links.append(Link(self._href.strip(), " ".join(self._buf).strip()))
            self._href = None

    def handle_data(self, data):
        self.text.append(data)
        if self._href is not None:
            self._buf.append(data.strip())


def parse_email(mid: str, raw: bytes) -> Email:
    msg = message_from_bytes(raw, policy=default_policy)
    sender = str(msg.get("From", ""))
    addr = parseaddr(sender)[1]
    plain = msg.get_body(preferencelist=("plain",))
    html = msg.get_body(preferencelist=("html",))
    links: list[Link] = []
    body = plain.get_content() if plain else ""
    if html:
        p = _Anchors()
        p.feed(html.get_content())
        links = p.links
        body = body or " ".join(t.strip() for t in p.text if t.strip())
    if not links:
        links = [Link(u, "") for u in _URL.findall(body)]
    web = [l for l in links if l.url.lower().startswith(("http://", "https://"))]
    return Email(id=mid, sender=sender, sender_domain=addr.rpartition("@")[2].lower(),
                 subject=str(msg.get("Subject", "")), body_text=body, links=tuple(dict.fromkeys(web)))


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
        return [m["id"] for m in res.get("messages", [])]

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
