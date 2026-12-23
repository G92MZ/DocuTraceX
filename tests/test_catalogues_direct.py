"""The public catalogues are never downloaded through the proxy of Settings: it is for the analyst's checks."""

from __future__ import annotations

import inspect
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from docutracex import appsettings, hijacklibs, lolrmm, mailintel, tlds
from docutracex.c2 import familyrules
from docutracex.config import settings
from docutracex.ml import family_download
from docutracex.registry import catalog


@pytest.fixture(autouse=True)
def _proxy_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "tools_dir", tmp_path)
    monkeypatch.setattr(appsettings, "proxy_url", lambda *_a: "http://192.0.2.1:8080")


class _Offline:
    def open(self, req, timeout=None):  # noqa: ANN001
        raise urllib.error.URLError("offline")


@pytest.mark.parametrize("mod", [lolrmm, hijacklibs, tlds, catalog, familyrules], ids=lambda m: m.__name__)
def test_catalogue_asks_only_for_the_direct_route(mod, monkeypatch: pytest.MonkeyPatch) -> None:  # noqa: ANN001
    asked: list = []
    monkeypatch.setattr(mailintel, "_routes", lambda proxy: asked.append(proxy) or [("direct", _Offline())])
    try:
        mod.download()
    except (ConnectionError, OSError):
        pass
    assert asked and set(asked) == {None}
    assert "proxy" not in inspect.signature(mod.download).parameters


def test_family_model_does_not_use_it(monkeypatch: pytest.MonkeyPatch) -> None:
    handlers: list = []
    monkeypatch.setattr(family_download, "_state", {"state": "idle"})
    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: handlers.append(h) or _Offline())
    family_download._run()
    assert handlers == [()] and family_download._state["state"] == "error"
