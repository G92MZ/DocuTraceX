"""The helper process kept between files: one that hangs or crashes is replaced, and the rest go on."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from docutracex import keepalive

HELPER = '''
import os, sys, time
from docutracex import keepalive

def answer(x):
    if x == "crash":
        os._exit(3)
    if x == "hang":
        time.sleep(60)
    if x == "noise":
        print("the library says something", flush=True)
    return {"pid": os.getpid(), "got": x}

keepalive.serve(answer)
'''


@pytest.fixture
def helper(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> str:
    (tmp_path / "dtx_test_helper.py").write_text(HELPER, encoding="utf-8")
    monkeypatch.setenv("PYTHONPATH", os.pathsep.join([str(tmp_path), str(Path(__file__).resolve().parents[1])]))
    yield "dtx_test_helper"
    for k in [k for k in keepalive._IDLE if k[1] == "dtx_test_helper"]:
        for w in keepalive._IDLE.pop(k):
            w.close()


def test_one_process_for_all(helper: str) -> None:
    got = [keepalive.ask(helper, x, 30) for x in ("a", "noise", "ñ\n€")]
    assert [g["got"] for g in got] == ["a", "noise", "ñ\n€"] and len({g["pid"] for g in got}) == 1


def test_a_crash_or_a_hang_is_only_of_that_file(helper: str) -> None:
    first = keepalive.ask(helper, "a", 30)["pid"]
    with pytest.raises(keepalive.Failed):
        keepalive.ask(helper, "crash", 30)
    second = keepalive.ask(helper, "b", 30)["pid"]
    t = time.monotonic()
    with pytest.raises(TimeoutError):
        keepalive.ask(helper, "hang", 0.5)
    assert time.monotonic() - t < 20
    assert len({first, second, keepalive.ask(helper, "c", 30)["pid"]}) == 3


def test_a_new_one_now_and_then_and_none_left_idle(helper: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(keepalive, "MAX_USES", 2)
    pids = [keepalive.ask(helper, i, 30)["pid"] for i in range(4)]
    assert pids[0] == pids[1] != pids[2] == pids[3]
    keepalive.ask(helper, "x", 30)
    key = (os.getpid(), helper)
    w = keepalive._IDLE[key][0]
    w.last -= 1000
    keepalive._tidy(key)
    assert keepalive._IDLE[key] == [] and w.p.poll() is not None
