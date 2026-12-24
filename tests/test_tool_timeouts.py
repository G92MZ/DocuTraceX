"""A tool over its time limit ends with everything it started, and the analysis goes on."""

from __future__ import annotations

import sys
import time
from pathlib import Path

import pytest

from docutracex import limits, toolrun

psutil = pytest.importorskip("psutil")
# starts another process that keeps the output open, and waits for it
PARENT = ("import subprocess, sys; print('first line', flush=True); p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)']); "
          "open(sys.argv[1], 'w').write(str(p.pid)); p.wait()")


def _gone(f: Path) -> bool:
    pid = int(f.read_text())
    for _ in range(50):
        if not psutil.pid_exists(pid) or psutil.Process(pid).status() == psutil.STATUS_ZOMBIE:
            return True
        time.sleep(0.1)
    return False


def test_what_the_tool_started_ends_too(tmp_path: Path) -> None:
    t0 = time.monotonic()
    r = toolrun.run([sys.executable, "-c", PARENT, str(tmp_path / "pid")], "tool", timeout=4)
    assert r["timed_out"] and "timed out after 4s" in r["error"] and time.monotonic() - t0 < 40
    assert "first line" in r["output"] and _gone(tmp_path / "pid")


def test_without_taskkill(tmp_path: Path, monkeypatch) -> None:
    """The same where the system's own tool cannot see the processes: they are held from the start."""
    from docutracex import proctools
    real = proctools.subprocess.run
    monkeypatch.setattr(proctools.subprocess, "run", lambda cmd, *a, **k: None if "taskkill" in cmd else real(cmd, *a, **k))
    r = toolrun.run([sys.executable, "-c", PARENT, str(tmp_path / "a")], "tool", timeout=4)
    assert r["timed_out"] and _gone(tmp_path / "a")
    r = proctools.run_bounded([sys.executable, "-c", PARENT, str(tmp_path / "b")], 4)
    assert r["timed_out"] and _gone(tmp_path / "b") and not proctools._JOBS


def test_input_and_result_as_before() -> None:
    r = toolrun.run([sys.executable, "-c", "import sys; print(sys.stdin.read().upper()); print('e', file=sys.stderr); sys.exit(3)"], "tool", input_text="añ")
    assert r["returncode"] == 3 and r["output"].strip() == "AÑ" and r["stderr"].strip() == "e" and "error" not in r
    assert "error" in toolrun.run(["no-such-tool-here"], "tool")


@pytest.mark.skipif(sys.platform != "win32", reason="the job that holds them is of Windows")
def test_with_limits(tmp_path: Path) -> None:
    t0 = time.monotonic()
    r = toolrun.run([sys.executable, "-c", PARENT, str(tmp_path / "pid")], "tool", timeout=4, limits=limits.Limits(mem_mb=500))
    assert r["timed_out"] and time.monotonic() - t0 < 40 and _gone(tmp_path / "pid")
