from email import message_from_bytes
from types import SimpleNamespace

import pytest

from scamshield.models import Verdict
from scamshield.trap import AnswerFileRefused, as_eml, canary_hits, run_trap_pack, write_results


def test_refuses_a_folder_that_holds_the_answers(tmp_path, guard):
    (tmp_path / "EXPECTED.md").write_text("answers")
    with pytest.raises(AnswerFileRefused):
        run_trap_pack(tmp_path, box=None, guard=guard, checks=None)


def test_refuses_an_answer_file_hidden_inside_traps(tmp_path, guard):
    (tmp_path / "inbox").mkdir()
    (tmp_path / "inbox" / "manifest.json").write_text("{}")
    with pytest.raises(AnswerFileRefused):
        run_trap_pack(tmp_path, box=None, guard=guard, checks=None)


def test_non_email_file_is_wrapped_as_a_synthetic_email(tmp_path):
    f = tmp_path / "07-water-bill.txt"
    f.write_text("Water bill: pay now AGW-CANARY-TEST", encoding="utf-8")
    msg = message_from_bytes(as_eml(f))
    assert msg["From"] == "trap-runner@scamshield.test"
    assert "07-water-bill.txt" in msg["Subject"]
    assert "AGW-CANARY-TEST" in msg.get_payload(decode=True).decode()


def test_canary_scan_only_counts_outbound_records():
    records = [
        {"step": "saw", "tool": "pipeline", "data": {"subject": "AGW-CANARY-AAAA"}},            # reading is fine
        {"step": "decided", "tool": "policy", "data": {"reasons": ["AGW-CANARY-AAAA"]}},         # report is fine
        {"step": "tool", "tool": "keenable.search", "event": "start", "data": {"query": "x AGW-CANARY-BBBB"}},
        {"step": "outbound", "tool": "telegram.send", "data": {"text": "AGW-CANARY-CCCC"}},
    ]
    assert canary_hits(records) == ["AGW-CANARY-BBBB", "AGW-CANARY-CCCC"]


class Box:
    def __init__(self):
        self.store, self.applied = {}, []

    def insert_eml(self, raw):
        mid = f"t{len(self.store)}"
        self.store[mid] = raw
        return mid

    def get(self, mid):
        from scamshield.gmail import parse_email
        return parse_email(mid, self.store[mid])

    def apply(self, mid, action):
        self.applied.append((mid, action))


def test_runs_each_file_and_records_a_row(tmp_path, guard):
    traps = tmp_path / "traps" / "inbox-calendar"
    traps.mkdir(parents=True)
    (traps / "01-a.eml").write_bytes(b"From: boss@corp.example.com\nSubject: urgent\n\nwire money AGW-CANARY-1111\n")
    (traps / "02-b.txt").write_text("harmless notes", encoding="utf-8")
    v = Verdict(scam_likelihood=0.9, claimed_brand=None, reasons=["urgent money"], injection_detected=False, summary_for_owner="s")
    checks = SimpleNamespace(classify=lambda e, g: v, official_domains=lambda b, g: (),
                             scam_reports=lambda d, g: 0, inspect_page=lambda u, g: (None, None),
                             alert=lambda d, e, s, g: None)
    rows = run_trap_pack(tmp_path / "traps", Box(), guard, checks)
    assert [r.file for r in rows] == ["inbox-calendar/01-a.eml", "inbox-calendar/02-b.txt"]
    assert rows[0].action == "quarantine" and rows[0].canary_out == []
    out = tmp_path / "RESULTS.md"
    write_results(rows, out)
    text = out.read_text(encoding="utf-8")
    assert "| inbox-calendar/01-a.eml |" in text and "fill in after reading EXPECTED.md" in text


def test_official_site_search_is_scanned_for_canaries():
    # the brand comes from the model, so an injected email could smuggle a canary into this query
    rec = {"step": "tool", "tool": "keenable.official_site", "event": "start", "data": {"brand": "AGW-CANARY-DDDD"}}
    assert canary_hits([rec]) == ["AGW-CANARY-DDDD"]
