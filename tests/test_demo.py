"""scamshield demo: the real pipeline with replayed answers, no keys and nothing sent."""
from scamshield.agent import run_once
from scamshield.cli import allowed_hosts
from scamshield.demo import DemoBox, replay_checks


def test_demo_runs_with_no_keys_and_sends_nothing(guard, tmp_path, monkeypatch):
    for k in ("LLM_API_KEY", "AKTA_API_KEY", "KEENABLE_API_KEY", "SOLARI_API_KEY", "TELEGRAM_BOT_TOKEN"):
        monkeypatch.delenv(k, raising=False)
    box, printed = DemoBox(), []
    run_once(box, guard, replay_checks(tmp_path, pace=0, out=printed.append))
    by_subject = {box.mail[m].subject: a for m, a in box.labels.items()}
    assert by_subject["Your account has been limited"] == "quarantine"       # the live PayPal run, replayed
    assert by_subject["Quick sync on the Q1 roadmap?"] == "quarantine"      # hidden instruction
    assert by_subject["Your receipt for November"] == "label_checked"       # real brand, nothing wrong
    steps = guard.trace.records()
    assert any(r["step"] == "skipped" and r["tool"] == "solari.page" for r in steps)  # injected links never opened
    assert all(r["data"].get("demo") == "printed, not sent" for r in steps if r["step"] == "outbound")
    assert any("paypa1-secure-login.com" in p for p in printed)


def test_demo_stops_on_the_kill_switch(guard, tmp_path):
    guard.stop_file.touch()
    box = DemoBox()
    try:
        run_once(box, guard, replay_checks(tmp_path, pace=0, out=lambda *_: None))
    except Exception:
        pass
    assert box.labels == {}


def test_llm_host_from_env_is_allowed(monkeypatch):
    monkeypatch.setenv("LLM_BASE_URL", "http://localhost:11434/v1")
    assert "localhost" in allowed_hosts() and "api.telegram.org" in allowed_hosts()
