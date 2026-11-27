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
