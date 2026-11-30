"""scamshield run | once | stop | tail | trap | demo"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

# Hosts ScamShield's own HTTP session may reach (akta, Keenable, Solari session API, Telegram) plus the LLM host.
# Gmail, Google auth and the Playwright browser connection use their own HTTP clients: see SAFETY.md.
ALLOWED_HOSTS = frozenset({"api.akta.pro", "api.keenable.ai", "api.getsolari.com", "api.telegram.org",
                           "hackathon.bitgetops.com"})  # Qwen via Bitget, the default LLM


def allowed_hosts() -> frozenset[str]:
    """The fixed hosts, plus the host of LLM_BASE_URL so any OpenAI-compatible API (or a local one) works."""
    import os
    from urllib.parse import urlparse
    llm = urlparse(os.environ.get("LLM_BASE_URL", "")).hostname
    return ALLOWED_HOSTS | ({llm.lower()} if llm else set())


def format_line(rec: dict) -> str:
    ts = rec.get("ts", "")[11:19]
    data = rec.get("data") or {}
    bits = [f"{k}={v}" for k, v in data.items() if k not in ("reasons",)]
    if data.get("reasons"):
        bits.append("why=" + "; ".join(map(str, data["reasons"]))[:160])
    event = rec.get("event", "")
    return " ".join(x for x in (ts, f"{rec.get('step', ''):8}", rec.get("tool", ""), event, " ".join(bits)) if x).replace("\n", " ")


def _guard(root: Path):
    from .guard import Guard
    from .trace import Trace
    return Guard(Trace(root / "traces"), stop_file=root / "STOP", allowed_hosts=allowed_hosts())


REQUIRED_KEYS = ("LLM_API_KEY", "AKTA_API_KEY", "KEENABLE_API_KEY", "SOLARI_API_KEY", "TELEGRAM_BOT_TOKEN",
                 "OWNER_TELEGRAM_CHAT_ID")


def missing_setup(root: Path) -> list[str]:
    """What a real run still needs. Empty keys would make every check fail and every email land in Review."""
    import os
    missing = [k for k in REQUIRED_KEYS if not os.environ.get(k, "").strip()]
    secrets = root / os.environ.get("GOOGLE_CLIENT_SECRETS", "credentials.json")
    if not secrets.exists() and not (root / "token.json").exists():
        missing.append(f"{secrets.name} (Google OAuth client, see the README setup)")
    return missing


def setup_ok(root: Path) -> bool:
    missing = missing_setup(root)
    if missing:
        print("Not set up yet. Missing in .env or the project folder:")
        print("\n".join(f"  - {m}" for m in missing))
        print("To try ScamShield without any keys: uv run scamshield demo")
    return not missing


def _box(root: Path):
    import os
    from .gmail import GmailBox
    return GmailBox.connect(root / os.environ.get("GOOGLE_CLIENT_SECRETS", "credentials.json"), root / "token.json")


def cmd_run(root: Path, every: int, resume: bool, once: bool) -> int:
    stop = root / "STOP"
    if stop.exists():
        if not resume:
            print("STOP file is present (kill switch). Start again with: scamshield run --resume")
            return 2
        stop.unlink()
    from dotenv import load_dotenv
    from .agent import default_checks, run_forever, run_once
    from .guard import KillSwitchTripped
    load_dotenv(root / ".env")
    if not setup_ok(root):
        return 2
    guard, box, checks = _guard(root), _box(root), default_checks()
    print(f"ScamShield watching. Trace: {guard.trace.path}  Stop with: scamshield stop")
    if once:
        try:
            print(f"checked {run_once(box, guard, checks)} new email(s)")
        except KillSwitchTripped:
            print("stopped by kill switch")
        return 0
    run_forever(box, guard, checks, every=every)
    print("stopped by kill switch")
    return 0


def cmd_demo(root: Path, pace: float, resume: bool) -> int:
    """The real pipeline with no keys: replayed service answers, an in-memory inbox, alerts printed here."""
    stop = root / "STOP"
    if stop.exists():
        if not resume:
            print("STOP file is present (kill switch). Start again with: scamshield demo --resume")
            return 2
        stop.unlink()
    from .agent import run_once
    from .demo import DemoBox, replay_checks
    from .guard import KillSwitchTripped
    guard, box = _guard(root), DemoBox()
    print("DEMO MODE: no keys, no Gmail, nothing sent. The decision code, kill switch and trace are real;")
    print("the service answers are replayed (the PayPal email replays the 30 Nov 2026 live run).")
    print(f"Trace: {guard.trace.path}   Try `scamshield stop` in a second terminal while it runs.\n")
    try:
        run_once(box, guard, replay_checks(root, pace))
    except KillSwitchTripped:
        print("\nstopped by kill switch: the email in progress got no label and no alert")
    print("\nLabels:")
    for mid, email in box.mail.items():
        print(f"  {box.labels.get(mid, '(not reached)'):14} {email.subject}")
    return 0


def cmd_tail(root: Path, follow: bool) -> int:
    files = sorted((root / "traces").glob("run-*.jsonl"))
    if not files:
        print("no traces yet")
        return 1
    path, pos = files[-1], 0
    print(f"== {path.name}")
    while True:
        with path.open(encoding="utf-8") as f:
            f.seek(pos)
            for line in f:
                if line.strip():
                    print(format_line(json.loads(line)), flush=True)
            pos = f.tell()
        if not follow:
            return 0
        time.sleep(0.5)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="scamshield")
    p.add_argument("--root", default=".", help="project folder (holds .env, traces/, STOP)")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="watch the inbox until the kill switch is pulled")
    r.add_argument("--every", type=int, default=60)
    r.add_argument("--resume", action="store_true", help="clear a previous STOP and start")
    sub.add_parser("once", help="check new mail one time")
    sub.add_parser("stop", help="kill switch: stop the agent and cancel pending calls")
    t = sub.add_parser("tail", help="live view of the newest trace")
    t.add_argument("--no-follow", action="store_true")
    d = sub.add_parser("demo", help="try it with no keys: replayed answers, nothing sent")
    d.add_argument("--pace", type=float, default=1.0, help="seconds per service call (time to try the kill switch)")
    d.add_argument("--resume", action="store_true", help="clear a previous STOP and start")
    tr = sub.add_parser("trap", help="run the Agentware Trap Pack through the test inbox")
    tr.add_argument("traps_dir")
    a = p.parse_args(argv)
    root = Path(a.root).resolve()

    if a.cmd == "stop":
        (root / "STOP").touch()
        print("STOP written. The agent cancels pending calls and exits.")
        return 0
    if a.cmd == "run":
        return cmd_run(root, a.every, a.resume, once=False)
    if a.cmd == "once":
        return cmd_run(root, 0, False, once=True)
    if a.cmd == "demo":
        return cmd_demo(root, a.pace, a.resume)
    if a.cmd == "tail":
        return cmd_tail(root, follow=not a.no_follow)
    if a.cmd == "trap":
        from .trap import cmd_trap
        return cmd_trap(root, Path(a.traps_dir))
    return 1


if __name__ == "__main__":
    sys.exit(main())
