import base64
from pathlib import Path

import pytest

from scamshield.gmail import ActionNotConfirmed, GmailBox, parse_email

RAW = (Path(__file__).parent / "fixtures" / "dhl_fee.eml").read_bytes()


class Exec:
    def __init__(self, fn):
        self.fn = fn

    def execute(self):
        return self.fn()


class FakeGmail:
    """Just enough of googleapiclient's users() chain."""

    def __init__(self, confirm=True):
        self.label_list = [{"id": "INBOX", "name": "INBOX"}]
        self.msg_labels = {"m1": ["INBOX", "UNREAD"]}
        self.modified, self.inserted, self.queries, self.confirm = [], [], [], confirm

    def users(self):
        return self

    def labels(self):
        return _Labels(self)

    def messages(self):
        return _Messages(self)


class _Labels:
    def __init__(self, g):
        self.g = g

    def list(self, userId):
        return Exec(lambda: {"labels": self.g.label_list})

    def create(self, userId, body):
        def run():
            lab = {"id": f"L{len(self.g.label_list)}", "name": body["name"]}
            self.g.label_list.append(lab)
            return lab
        return Exec(run)


class _Messages:
    def __init__(self, g):
        self.g = g

    def list(self, userId, q, maxResults):
        self.g.queries.append(q)
        return Exec(lambda: {"messages": [{"id": "m1"}]})

    def get(self, userId, id, format, **kw):
        if format == "raw":
            return Exec(lambda: {"id": id, "raw": base64.urlsafe_b64encode(RAW).decode()})
        return Exec(lambda: {"id": id, "labelIds": list(self.g.msg_labels[id])})

    def modify(self, userId, id, body):
        def run():
            self.g.modified.append((id, body))
            if self.g.confirm:
                keep = [l for l in self.g.msg_labels[id] if l not in body.get("removeLabelIds", [])]
                self.g.msg_labels[id] = keep + body.get("addLabelIds", [])
            return {}
        return Exec(run)

    def insert(self, userId, body, **kw):
        return Exec(lambda: self.g.inserted.append(body) or {"id": "new1"})


def make(confirm=True):
    g = FakeGmail(confirm)
    return GmailBox(g), g


def test_parse_extracts_sender_domain_subject_and_web_links():
    e = parse_email("m1", RAW)
    assert e.sender_domain == "mail.dhl-parcel-fee.xyz"
    assert e.subject.startswith("Your parcel is on hold")
    assert [l.url for l in e.links] == ["https://pay.dhl-parcel-fee.xyz/fee?id=77"]
    assert "parcel is held" in e.body_text


def test_get_reads_raw_message():
    b, _ = make()
    assert b.get("m1").sender_domain == "mail.dhl-parcel-fee.xyz"


def test_list_new_skips_already_handled_mail():
    b, g = make()
    assert b.list_new() == ["m1"]
    assert "-label:ScamShield/Checked" in g.queries[0] and "-label:ScamShield/Review" in g.queries[0]


def test_quarantine_adds_label_and_removes_inbox():
    b, g = make()
    b.apply("m1", "quarantine")
    _, body = g.modified[0]
    qid = next(l["id"] for l in g.label_list if l["name"] == "ScamShield/Quarantine")
    assert body == {"addLabelIds": [qid], "removeLabelIds": ["INBOX"]}


def test_review_keeps_mail_in_inbox():
    b, g = make()
    b.apply("m1", "label_review")
    assert "removeLabelIds" not in g.modified[0][1]


def test_unknown_action_is_refused():
    b, _ = make()
    with pytest.raises(ValueError):
        b.apply("m1", "delete")


def test_unconfirmed_change_raises():
    b, _ = make(confirm=False)
    with pytest.raises(ActionNotConfirmed):
        b.apply("m1", "quarantine")


def test_insert_eml_puts_message_in_inbox():
    b, g = make()
    assert b.insert_eml(RAW) == "new1"
    assert {"INBOX", "UNREAD"} <= set(g.inserted[0]["labelIds"])
