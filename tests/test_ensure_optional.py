"""run.py heals the optional runtimes (boxjs, box-ps), marker-guarded."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import setup_portable_python as sp  # noqa: E402


def test_marker_roundtrip(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(sp, "TOOLS", tmp_path)
    assert sp._marked("boxjs") is False
    sp._mark_failed("boxjs")
    assert sp._marked("boxjs") is True
    sp._clear_mark("boxjs")
    assert sp._marked("boxjs") is False


def _others_present(monkeypatch) -> None:
    """Every other optional runtime reported present: no real download or build under tests."""
    for name in dir(sp):
        if name.endswith("_ok") and name.startswith("_") and name not in ("_boxjs_ok", "_boxps_ok"):
            monkeypatch.setattr(sp, name, lambda *_a, **_k: True)


def test_attempts_once_then_skips_on_failure(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(sp, "TOOLS", tmp_path)
    _others_present(monkeypatch)
    calls = {"boxjs": 0, "boxps": 0}
    monkeypatch.setattr(sp, "_boxjs_ok", lambda: False)
    monkeypatch.setattr(sp, "_boxps_ok", lambda: False)
    monkeypatch.setattr(sp, "install_boxjs", lambda: calls.__setitem__("boxjs", calls["boxjs"] + 1) or False)
    monkeypatch.setattr(sp, "install_boxps", lambda: calls.__setitem__("boxps", calls["boxps"] + 1) or False)

    sp._ensure_optional()                      # first start: tries, fails, marks
    assert calls == {"boxjs": 1, "boxps": 1}
    assert sp._marked("boxjs") and sp._marked("boxps")

    sp._ensure_optional()                      # next start: skipped (marker)
    assert calls == {"boxjs": 1, "boxps": 1}


def test_mark_cleared_when_runtime_present(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(sp, "TOOLS", tmp_path)
    _others_present(monkeypatch)
    sp._mark_failed("boxjs")
    monkeypatch.setattr(sp, "_boxjs_ok", lambda: True)
    monkeypatch.setattr(sp, "_boxps_ok", lambda: True)
    sp._ensure_optional()
    assert not sp._marked("boxjs")          # present now -> stale marker cleared


def test_a_helper_that_exits_does_not_stop_the_start(tmp_path, monkeypatch) -> None:
    """A provisioning helper calling sys.exit (no portable interpreter yet) is marked, not fatal."""
    monkeypatch.setattr(sp, "TOOLS", tmp_path)
    _others_present(monkeypatch)
    monkeypatch.setattr(sp, "_boxjs_ok", lambda: False)
    monkeypatch.setattr(sp, "_boxps_ok", lambda: True)
    monkeypatch.setattr(sp, "install_boxjs", lambda: (_ for _ in ()).throw(SystemExit("no interpreter")))
    sp._ensure_optional()
    assert sp._marked("boxjs")
