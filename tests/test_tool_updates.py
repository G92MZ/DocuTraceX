"""The weekly look at newer versions of the pinned tools, its issue, and the version rows of Diagnostics."""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import setup_portable_python as sp  # noqa: E402
import tool_updates as tu  # noqa: E402

ROW = {"name": "Tool", "pin": "1.2.0", "where": "app", "source": "some/repo", "tag": r"^v?(\d+(?:\.\d+)+)$", "note": ""}


def test_versions_are_compared_as_numbers() -> None:
    assert tu.key("1.1024") > tu.key("1.999") and tu.key("9.1.0") == tu.key("v9.1") and tu.key("26.06") > tu.key("26.02")
    assert tu.key("21.0.12+8") > tu.key("21+35") and tu.key("21.0.12+9") > tu.key("21.0.12+8")
    node = r"^v(22\.\d+\.\d+)$"
    assert tu.newest(["v22.9.0", "v22.24.0", "v26.1.0", "v22.30.0-rc.1"], node) == "22.24.0"      # its branch, no pre-releases
    assert tu.newest(["nightly"], node) == ""


def test_only_the_newer_ones_are_listed_and_failures_are_told() -> None:
    def get(source):
        if source == "down":
            raise OSError
        return {"some/repo": ["v1.3", "v1.2.0"], "same": ["1.2"], "older": ["1.1"], "empty": ["x"]}[source]
    news, failed = tu.look([{**ROW, "source": s, "name": s} for s in ("some/repo", "same", "older", "empty", "down")], get)
    assert [(n["name"], n["last"]) for n in news] == [("some/repo", "1.3")]
    assert failed == ["empty (no version found)", "down (OSError)"]
    text = tu.markdown(news, failed, 5)
    assert "1 of the 5" in text and "[1.3](https://github.com/some/repo/releases)" in text and "empty (no version" in text


def test_every_watched_tool_has_a_pin_its_own_pattern_reads() -> None:
    rows = tu.watched()
    assert len({r["name"] for r in rows}) == len(rows) >= 18
    assert {"7-Zip", "Node.js", "speakeasy", "Kuna", "capa"} <= {r["name"] for r in rows}
    assert all(tu.key(r["pin"])[0] for r in rows)


def _gh(open_issues, calls):
    def gh(*args, body=None):
        calls.append((*args[:2], body))
        return json.dumps(open_issues) if args[:2] == ("issue", "list") else ""
    return gh


def test_one_issue_opened_updated_and_closed() -> None:
    news = [{**ROW, "last": "1.3"}]
    calls: list = []
    assert tu.issue(news, [], "text", _gh([], calls)) == "opened"
    body = calls[-1][2]
    bot = {"number": 7, "title": tu.TITLE, "body": body, "author": {"is_bot": True}}
    assert tu.issue(news, [], "text", _gh([bot], [])) == "no change"
    calls = []
    assert tu.issue(news, [], "better text", _gh([bot], calls)) == "text updated"             # same versions: no comment
    assert [c[1] for c in calls] == ["list", "edit"]
    calls = []
    assert tu.issue([{**ROW, "last": "1.4"}], [], "text", _gh([bot], calls)) == "updated"
    assert [c[1] for c in calls] == ["list", "edit", "comment"]
    assert tu.issue([{**ROW, "last": "1.4"}], ["x (URLError)"], "text", _gh([bot], [])) == "no change"
    assert tu.issue([], [], "text", _gh([bot], [])) == "closed"
    assert tu.issue([], ["x (URLError)"], "text", _gh([bot], [])) == "nothing new"           # not known: not closed
    # somebody else's issue with the same title is never edited or closed
    other = {**bot, "author": {"is_bot": False}}
    assert tu.issue([], [], "text", _gh([other], [])) == "nothing new"


def _install(monkeypatch, tmp_path, *, note: str, pin: str = "2.0"):
    d = tmp_path / "node"
    d.mkdir()
    (d / sp.VERSION_NOTE).write_text(note)
    loose = tmp_path / "upx"
    loose.mkdir()
    (loose / sp.VERSION_NOTE).write_text("latest")
    monkeypatch.setattr(sp, "pinned_tools", lambda: [{"name": "node", "dir": d, "version": pin, "before": "1.0",
                                                      "ok": lambda: True, "install": lambda: True}])
    monkeypatch.setattr(sp, "unpinned_tools", lambda: [{"name": "upx", "dir": loose, "ok": lambda: True,
                                                        "install": lambda: False}])
    return loose


def test_diagnostics_says_which_version_is_installed(monkeypatch, tmp_path) -> None:
    from docutracex import deps, diag_retry
    loose = _install(monkeypatch, tmp_path, note="1.0")
    node, upx, _apis = deps._tool_version_checks()
    assert node.name == "Node.js" and node.status == "warn" and node.detail == "installed 1.0 · in use now 2.0"
    assert upx.status == "ok"
    assert {node.retry, upx.retry} <= set(diag_retry.COMPONENTS) <= set(sp.COMPONENTS)
    (tmp_path / "node" / sp.VERSION_NOTE).write_text("2.0")
    month_ago = time.time() - 40 * 86400
    os.utime(loose / sp.VERSION_NOTE, (month_ago, month_ago))
    node, upx, _apis = deps._tool_version_checks()
    assert node.status == "ok" and upx.status == "warn" and "40 day(s) ago" in upx.detail


def test_a_failed_refresh_of_an_unpinned_tool_keeps_it(monkeypatch, tmp_path) -> None:
    loose = _install(monkeypatch, tmp_path, note="1.0")
    assert sp._refresh_unpinned("upx") is False and (loose / sp.VERSION_NOTE).read_text() == "latest"
