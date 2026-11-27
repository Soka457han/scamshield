"""scamshield run | once | stop | tail | trap"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

# Hosts ScamShield's own HTTP session may reach (akta, Keenable, Solari session API, Telegram).
# Gmail, Google auth and the Anthropic SDK use their own HTTP clients: see SAFETY.md.
ALLOWED_HOSTS = frozenset({"api.akta.pro", "api.keenable.ai", "api.getsolari.com", "api.telegram.org"})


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
    return Guard(Trace(root / "traces"), stop_file=root / "STOP", allowed_hosts=ALLOWED_HOSTS)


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
    if a.cmd == "tail":
        return cmd_tail(root, follow=not a.no_follow)
    if a.cmd == "trap":
        from .trap import cmd_trap
        return cmd_trap(root, Path(a.traps_dir))
    return 1


if __name__ == "__main__":
    sys.exit(main())
