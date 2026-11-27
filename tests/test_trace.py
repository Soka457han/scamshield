import json

from scamshield.trace import Trace


def test_write_appends_one_json_line_with_run_id(tmp_path):
    t = Trace(tmp_path)
    t.write(step="saw", tool="gmail.get", data={"subject": "hi"})
    lines = t.path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    rec = json.loads(lines[0])
    assert rec["run_id"] == t.run_id
    assert rec["step"] == "saw" and rec["tool"] == "gmail.get"
    assert "ts" in rec and rec["data"] == {"subject": "hi"}


def test_secret_looking_keys_are_redacted_at_any_depth(tmp_path):
    t = Trace(tmp_path)
    t.write(step="x", tool="t", data={"api_key": "sk-1", "nested": {"cdpEndpoint": "wss://x", "Authorization": "Bearer y"}, "ok": 1})
    rec = json.loads(t.path.read_text(encoding="utf-8"))
    assert rec["data"]["api_key"] == "[REDACTED]"
    assert rec["data"]["nested"] == {"cdpEndpoint": "[REDACTED]", "Authorization": "[REDACTED]"}
    assert rec["data"]["ok"] == 1


def test_records_returns_written_records(tmp_path):
    t = Trace(tmp_path)
    t.write(step="a", tool="t", data={})
    t.write(step="b", tool="t", data={})
    assert [r["step"] for r in t.records()] == ["a", "b"]


def test_tokens_inside_strings_are_scrubbed(tmp_path):
    t = Trace(tmp_path)
    t.write(step="x", tool="telegram.alert", data={},
            error="ConnectionError: https://api.telegram.org/bot123456:AAH-abcdefghijklmnopqrstuvwxyz012345/sendMessage",
            note="key sk-ant-api03-SECRETSECRET and slr_live_abc123 and keen_xyz789")
    raw = t.path.read_text(encoding="utf-8")
    for secret in ("AAH-abcdefghijklmnopqrstuvwxyz012345", "SECRETSECRET", "slr_live_abc123", "keen_xyz789"):
        assert secret not in raw
