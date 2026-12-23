"""The browser opens when the app is up, only for somebody at this computer."""

from __future__ import annotations

import webbrowser
from types import SimpleNamespace

import pytest

from docutracex import __main__ as M


@pytest.fixture()
def desk(monkeypatch: pytest.MonkeyPatch):
    for k in ("DOCUTRACEX_NO_BROWSER", "SSH_CONNECTION", "SSH_TTY", "WAYLAND_DISPLAY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    return monkeypatch


def test_when_it_is_wanted(desk: pytest.MonkeyPatch) -> None:
    desk.setattr(M.sys, "stdout", SimpleNamespace(isatty=lambda: True, write=lambda s: len(s), flush=lambda: None))
    assert M.browser_wanted()
    for k, v in (("DOCUTRACEX_NO_BROWSER", "1"), ("SSH_CONNECTION", "192.0.2.1 1 192.0.2.2 22")):
        desk.setenv(k, v)
        assert not M.browser_wanted()
        desk.delenv(k)
    desk.setenv("DOCUTRACEX_NO_BROWSER", "0")
    assert M.browser_wanted()
    desk.setattr(M.sys, "platform", "linux")
    desk.delenv("DISPLAY")
    assert not M.browser_wanted()                              # no desktop
    desk.setattr(M.sys, "platform", "win32")
    assert M.browser_wanted()
    desk.setattr(M.sys, "stdout", None)                        # pythonw, a service
    assert not M.browser_wanted()


def test_only_once_it_listens(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str] = []
    monkeypatch.setattr(webbrowser, "open", lambda u: seen.append(u) or True)
    s = SimpleNamespace(started=False, should_exit=False)
    t = M.open_when_up(s, "https://127.0.0.1:8000")
    t.join(0.4)
    assert t.is_alive() and not seen
    s.started = True
    t.join(5)
    assert seen == ["https://127.0.0.1:8000"]
    M.open_when_up(SimpleNamespace(started=False, should_exit=True), "https://x.example").join(5)      # it did not start
    assert len(seen) == 1
