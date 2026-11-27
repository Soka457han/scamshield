import json

import pytest
import requests

from scamshield.guard import Guard
from scamshield.trace import Trace

ALLOWED = frozenset({"api.akta.pro", "api.keenable.ai", "api.getsolari.com", "api.telegram.org"})


@pytest.fixture
def guard(tmp_path):
    return Guard(Trace(tmp_path / "traces"), stop_file=tmp_path / "STOP", allowed_hosts=ALLOWED)


class FakeHTTP:
    """Replaces the network under the guarded adapter. routes: {(METHOD, url_prefix): (status, body)}."""

    def __init__(self, routes):
        self.routes = routes
        self.requests = []

    def send(self, adapter, request, **kwargs):
        self.requests.append(request)
        for (method, prefix), (status, body) in self.routes.items():
            if request.method == method and request.url.startswith(prefix):
                r = requests.Response()
                r.status_code = status
                r._content = json.dumps(body).encode() if not isinstance(body, bytes) else body
                r.url = request.url
                r.request = request
                return r
        raise AssertionError(f"unexpected request {request.method} {request.url}")


@pytest.fixture
def fake_http(monkeypatch):
    def install(routes):
        fake = FakeHTTP(routes)
        monkeypatch.setattr(requests.adapters.HTTPAdapter, "send", lambda self, req, **kw: fake.send(self, req, **kw))
        return fake
    return install


@pytest.fixture(autouse=True)
def keys(monkeypatch):
    for k in ("AKTA_API_KEY", "KEENABLE_API_KEY", "SOLARI_API_KEY", "TELEGRAM_BOT_TOKEN"):
        monkeypatch.setenv(k, "test-" + k.lower())
    monkeypatch.setenv("OWNER_TELEGRAM_CHAT_ID", "4242")
