"""A big result arriving slowly after Stop is waited for, not cut off; a cut one gives a clear error."""
from __future__ import annotations

import subprocess
import sys
import threading

from docutracex.dynamic import runs

SLOW = r"""
import sys, time, json
sys.stdin.read()
time.sleep(0.3)
line = "@@DTX result " + json.dumps({"tool": "speakeasy", "stopped": True, "blob": "A" * 3_000_000}) + "\n"
for i in range(0, len(line), 250_000):            # ~3 MB over ~4 s: longer than the grace period
    sys.stdout.write(line[i:i + 250_000]); sys.stdout.flush(); time.sleep(0.35)
"""
CUT = r"""
import sys
sys.stdin.read()
sys.stdout.write('@@DTX result {"tool": "speakeasy", "blob": "' + "A" * 500_000); sys.stdout.flush()
"""


def _talk(code: str, monkeypatch, stop: bool) -> tuple[dict, list]:
    monkeypatch.setattr(runs, "GRACE", 1)
    monkeypatch.setattr(runs, "RESULT_IDLE", 5)
    proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    out: dict = {"error": ""}
    killed: list = []
    cancel = threading.Event()
    if stop:
        cancel.set()

    def hard() -> None:
        killed.append(True)
    runs._talk(proc, b"", out, 600, cancel, None, lambda: None, hard)
    proc.kill()
    return out, killed


def test_big_result_after_stop_is_not_cut(monkeypatch) -> None:
    out, killed = _talk(SLOW, monkeypatch, stop=True)
    assert not killed, "the run was killed while its result was arriving"
    assert out["state"] == "stopped" and len(out["result"]["blob"]) == 3_000_000


def test_cut_result_gives_a_clear_error(monkeypatch) -> None:
    out, _ = _talk(CUT, monkeypatch, stop=False)
    assert out["state"] == "failed" and "result arrived incomplete" in out["error"]
    assert "result" not in out
