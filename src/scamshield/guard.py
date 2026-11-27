"""Every external call goes through Guard: kill switch, egress allowlist, audit trace."""
from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from concurrent.futures import TimeoutError as FutureTimeout
from pathlib import Path
from typing import Callable, TypeVar
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter

from .trace import Trace

T = TypeVar("T")


class KillSwitchTripped(Exception):
    """The STOP file exists: nothing else may run."""


class EgressBlocked(Exception):
    """A request tried to reach a host that is not on the allowlist."""


class _GuardedAdapter(HTTPAdapter):
    def __init__(self, guard: "Guard"):
        super().__init__()
        self._guard = guard

    def send(self, request, **kwargs):
        host = urlparse(request.url).hostname or ""
        if self._guard.stopped():
            raise KillSwitchTripped(f"STOP before request to {host}")
        if host not in self._guard.allowed_hosts:
            self._guard.trace.write("egress", "http", {"host": host}, event="blocked")
            raise EgressBlocked(host)
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = self._guard.timeout
        return super().send(request, **kwargs)


class Guard:
    def __init__(self, trace: Trace, stop_file: Path, allowed_hosts: frozenset[str],
                 workers: int = 2, timeout: float = 30.0):
        self.trace = trace
        self.stop_file = Path(stop_file)
        self.allowed_hosts = allowed_hosts
        self.workers = workers
        self.timeout = timeout

    def stopped(self) -> bool:
        return self.stop_file.exists()

    def _refuse_if_stopped(self, tool: str, summary: dict) -> None:
        if self.stopped():
            self.trace.write("tool", tool, summary, event="cancelled", reason="kill switch")
            raise KillSwitchTripped(tool)

    def call(self, tool: str, fn: Callable[..., T], *args, summary: dict | None = None, **kw) -> T:
        summary = summary or {}
        self._refuse_if_stopped(tool, summary)
        self.trace.write("tool", tool, summary, event="start")
        t0 = time.monotonic()
        try:
            result = fn(*args, **kw)
        except Exception as e:
            self.trace.write("tool", tool, summary, event="error", error=f"{type(e).__name__}: {e}")
            raise
        self.trace.write("tool", tool, summary, event="end", ms=round((time.monotonic() - t0) * 1000))
        return result

    def map(self, tool: str, fn: Callable, items: list, summary_of: Callable[[object], dict]) -> list:
        """Run fn over items in parallel. On STOP, calls not yet started are cancelled and traced."""
        ex = ThreadPoolExecutor(max_workers=self.workers)
        futures = [(item, ex.submit(self.call, tool, fn, item, summary=summary_of(item))) for item in items]
        try:
            results = []
            for item, fut in futures:
                while True:
                    try:
                        results.append(fut.result(timeout=0.05))
                        break
                    except FutureTimeout:
                        if self.stopped():
                            for pending_item, f in futures:
                                if f.cancel():
                                    self.trace.write("tool", tool, summary_of(pending_item),
                                                     event="cancelled", reason="kill switch")
                            raise KillSwitchTripped(tool)
            return results
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    def http(self) -> requests.Session:
        s = requests.Session()
        adapter = _GuardedAdapter(self)
        s.mount("https://", adapter)
        s.mount("http://", adapter)
        return s
