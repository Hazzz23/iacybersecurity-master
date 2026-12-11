"""Politeness del fuzzer: throttling y robots.txt.

Sin red real: se ejercita _Ctx directamente con una sesion falsa y un
RobotFileParser construido en memoria.
"""
import time
from urllib.robotparser import RobotFileParser

from attacks.fuzzer import _Ctx, _load_robots


class _FakeResp:
    def __init__(self, text="ok", status=200):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": "text/html"}


class _FakeSession:
    def __init__(self):
        self.calls = []

    def get(self, url, **kw):
        self.calls.append(url)
        return _FakeResp()

    def post(self, url, **kw):
        self.calls.append(url)
        return _FakeResp()


def test_delay_throttles_requests():
    ctx = _Ctx(_FakeSession(), timeout=1.0, fast=True, delay=0.05)
    t0 = time.time()
    ctx.get("http://x/a")
    ctx.get("http://x/b")
    assert time.time() - t0 >= 0.09   # 2 pausas de ~0.05s
    assert ctx.req == 2


def test_no_delay_by_default():
    ctx = _Ctx(_FakeSession(), timeout=1.0, fast=True)
    assert ctx.delay == 0.0
    ctx.get("http://x/a")
    assert ctx.req == 1


def test_robots_blocks_disallowed_paths():
    rp = RobotFileParser()
    rp.parse(["User-agent: *", "Disallow: /admin"])
    sess = _FakeSession()
    ctx = _Ctx(sess, timeout=1.0, fast=True, robots=rp)

    assert ctx.get("http://x/admin/panel") is None
    assert ctx.skipped == 1
    assert ctx.req == 0

    assert ctx.get("http://x/public") is not None
    assert ctx.req == 1
    assert "http://x/public" in sess.calls
    assert "http://x/admin/panel" not in sess.calls


def test_allowed_true_when_no_robots():
    ctx = _Ctx(_FakeSession(), timeout=1.0, fast=True, robots=None)
    assert ctx.allowed("http://x/anything") is True


def test_load_robots_parses_session_response():
    class _S:
        def get(self, url, **kw):
            return _FakeResp("User-agent: *\nDisallow: /secret", 200)

    rp = _load_robots(_S(), "http://x", timeout=1.0)
    assert rp is not None
    assert rp.can_fetch("*", "http://x/secret/data") is False
    assert rp.can_fetch("*", "http://x/open") is True


def test_load_robots_returns_none_on_404():
    class _S:
        def get(self, url, **kw):
            return _FakeResp("not found", 404)

    assert _load_robots(_S(), "http://x", timeout=1.0) is None
