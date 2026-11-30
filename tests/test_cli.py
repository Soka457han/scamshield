from scamshield import cli


def test_stop_creates_stop_file(tmp_path):
    assert cli.main(["--root", str(tmp_path), "stop"]) == 0
    assert (tmp_path / "STOP").exists()


def test_run_refuses_to_start_while_stop_file_exists(tmp_path):
    (tmp_path / "STOP").touch()
    assert cli.main(["--root", str(tmp_path), "run"]) == 2


def test_format_line_is_one_readable_line():
    line = cli.format_line({"ts": "2026-11-28T10:00:01+00:00", "step": "decided", "tool": "policy",
                            "data": {"action": "quarantine", "reasons": ["fake fee"]}})
    assert line.startswith("10:00:01") and "decided" in line and "quarantine" in line and "\n" not in line


def test_run_without_keys_names_what_is_missing_and_points_to_the_demo(tmp_path, monkeypatch, capsys):
    from scamshield.cli import REQUIRED_KEYS, main
    for k in REQUIRED_KEYS:
        monkeypatch.setenv(k, "")
    assert main(["--root", str(tmp_path), "once"]) == 2
    out = capsys.readouterr().out
    assert "LLM_API_KEY" in out and "credentials.json" in out and "scamshield demo" in out
