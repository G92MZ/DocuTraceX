"""The "What changes" column of the weekly issue: short, plain text, and never a reason to lose the list."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import tool_notes as tn
import tool_updates as tu

ROW = {"name": "Tool", "pin": "1.2.0", "last": "1.4", "where": "app", "source": "some/repo", "tag": r"^v?(\d+(?:\.\d+)+)$", "note": ""}


def releases(*rs) -> str:
    return json.dumps([{"tag_name": t, "body": b, "draft": False, "prerelease": t.endswith("rc")} for t, b in rs])


@pytest.mark.parametrize(("raw", "out"), [
    ("Fix the [parser](https://a.example/1) by @someone in https://github.com/x/y/pull/3", "Fix the parser"),
    ("**cli**: `--x` | <b>bold</b> <!-- tool-updates 1 --> x/y#12 GH#4", "cli: --x bold"),
    ("[[`0a1b2c3d4e`](https://a.example)] - **http**: faster (Some One) [#123](https://a.example)", "http: faster (Some One)"),
    ("PR #12: Support x (#12)", "Support x"),
    ("Faster loops (:issue:`5773`, :issue:`5799`)", "Faster loops"),
])
def test_nothing_is_a_link_a_mention_or_html(raw, out) -> None:
    assert tn.plain(raw) == out


def test_long_items_are_cut_at_a_word() -> None:
    t = tn.plain("word " * 100)
    assert len(t) <= tn.LONGEST + 1 and t.endswith("word…")


def test_text_made_to_be_slow_is_not() -> None:
    start = time.monotonic()
    for t in ("(:issue:" + ",:issue:'" * 5000, "[" * 9000, "<" * 9000, "a/" * 5000, "( " * 5000, " by @" * 3000):
        tn.plain(t)
    assert time.monotonic() - start < 2


def test_the_versions_between_are_read_security_first() -> None:
    body = releases(("v1.5", "- not yet, it is newer\n"), ("v1.4", "## New\n- A new option for the parser\n  that goes on\n- Bump x from 1 to 2\n"),
                    ("v1.3", "* Fixes CVE-2020-0000 in the reader\r\n* @x made their first contribution\n"), ("v1.3.9rc", "- pre-release item\n"),
                    ("v1.2.0", "- the version in use\n"))
    items, count = tn.notes(ROW, tu.key, lambda _u: body)
    assert items == ["Fixes CVE-2020-0000 in the reader", "A new option for the parser that goes on"] and count == 2
    cell = tn.cell(ROW, tu.key, lambda _u: body)
    assert cell.count("<br>") == 2 and "2 versions" in cell and "\n" not in cell


def test_java_lupa_and_pypy_have_their_own_notes() -> None:
    java = json.dumps({"release_notes": [{"title": "A window fix", "component": "client-libs"}, {"title": "TLS fix", "component": "security-libs"}]})
    assert tn.notes({**ROW, "name": "Java runtime", "last": "21.0.9+1"}, tu.key, lambda _u: java)[0][:2] == ["2 fixes", "TLS fix (security-libs)"]
    lupa = "Log\n===\n\n1.4 (2027-01-01)\n---------------\n\n* The newest change here\n\n\n1.2 (2026-01-01)\n----------------\n\n* An old change here\n"
    assert tn.notes({**ROW, "name": "lupa"}, tu.key, lambda _u: lupa) == (["The newest change here"], 1)
    pypy = "- PyPy2.7, an introduction\n\nChangelog\n=========\n\nFor all\n-------\n- A change for everybody\n- Windows: fix ``_ssl`` on 2.7\n\nPython 3.12\n-----------\n- Not ours at all\n"
    assert tn.notes({**ROW, "name": "PyPy 2.7"}, tu.key, lambda _u: pypy)[0] == ["Windows: fix _ssl on 2.7", "A change for everybody"]


def test_without_notes_the_list_is_still_there() -> None:
    def down(_u):
        raise OSError
    assert tn.cell(ROW, tu.key, down) == "no summary: see its notes" == tn.cell(ROW, tu.key, lambda _u: "[]")
    assert set(tn.REPO) <= {r["name"] for r in tu.watched()}
