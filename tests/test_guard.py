import threading
import time

import pytest

from scamshield.guard import EgressBlocked, Guard, KillSwitchTripped
from scamshield.trace import Trace


@pytest.fixture
def guard(tmp_path):
    return Guard(Trace(tmp_path / "traces"), stop_file=tmp_path / "STOP",
                 allowed_hosts=frozenset({"api.keenable.ai"}), workers=2)


def events(guard, event):
    return [r for r in guard.trace.records() if r.get("event") == event]


def test_stop_file_blocks_call_and_fn_never_runs(guard):
    guard.stop_file.touch()
    ran = []
    with pytest.raises(KillSwitchTripped):
        guard.call("gmail.apply", lambda: ran.append(1), summary={"id": "m1"})
    assert ran == []
    assert [r["tool"] for r in events(guard, "cancelled")] == ["gmail.apply"]


def test_map_cancels_pending_calls_when_stop_appears(guard):
    started = threading.Event()

    def slow(x):
        started.set()
        time.sleep(0.5)
        return x

    def stopper():
        started.wait()
        guard.stop_file.touch()

    threading.Thread(target=stopper).start()
    with pytest.raises(KillSwitchTripped):
        guard.map("solari.inspect", slow, [1, 2, 3, 4], summary_of=lambda x: {"item": x})
    assert len(events(guard, "end")) <= 2
    assert len(events(guard, "cancelled")) >= 2


def test_map_returns_results_in_order_when_not_stopped(guard):
    assert guard.map("t", lambda x: x * 2, [1, 2, 3], summary_of=lambda x: {}) == [2, 4, 6]


def test_egress_to_unlisted_host_is_blocked(guard):
    with pytest.raises(EgressBlocked):
        guard.http().get("https://evil.example.com/collect")


def test_http_request_after_stop_is_refused(guard):
    guard.stop_file.touch()
    with pytest.raises(KillSwitchTripped):
        guard.http().get("https://api.keenable.ai/v1/search")


def test_error_is_traced_and_propagates(guard):
    def boom():
        raise ValueError("bad input")

    with pytest.raises(ValueError):
        guard.call("akta.search", boom, summary={})
    err = events(guard, "error")
    assert err and err[0]["error"] == "ValueError: bad input"
