"""An analysis and everything it starts: limits, cancelling, nothing left behind."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from docutracex import proctree as P

# a process that starts another in a session of its own (as the tools do), which starts another
CHAIN = ("import subprocess,sys,time;d=int(sys.argv[1]);f=open(sys.argv[2],'a');import os;f.write(f'{os.getpid()}\\n');f.close();"
         "p=subprocess.Popen([sys.executable,'-c',sys.argv[3],str(d-1),*sys.argv[2:]],start_new_session=True) if d else None;"
         "exec(sys.argv[4]);time.sleep(60)")


def _tree(tmp_path: Path, work: str = "", **limits: int) -> tuple[P.Tree, Path]:
    pids = tmp_path / "pids"
    proc = subprocess.Popen([sys.executable, "-c", CHAIN, "2", str(pids), CHAIN, work], stdout=subprocess.DEVNULL, **P.popen_flags())
    return P.Tree(proc, **limits), pids


def _alive(pid: int) -> bool:
    if os.name == "nt":
        r = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True, check=False)
        return str(pid) in r.stdout
    return pid in P._processes()


def _all_gone(pids: Path) -> bool:
    got = [int(x) for x in pids.read_text().split()]
    assert len(got) == 3
    for _ in range(40):
        if not any(map(_alive, got)):
            return True
        time.sleep(0.1)
    return False


def _started(pids: Path) -> None:
    for _ in range(200):
        if pids.is_file() and len(pids.read_text().split()) == 3:
            return
        time.sleep(0.05)
    raise AssertionError("the chain did not start")


def test_cancel_ends_every_process(tmp_path: Path) -> None:
    t, pids = _tree(tmp_path)
    stop = threading.Event()

    def later() -> None:
        _started(pids)
        time.sleep(1.2)
        stop.set()
    threading.Thread(target=later).start()
    with pytest.raises(P.Stopped) as e:
        t.wait(60, stop)
    t.close()
    assert e.value.why == "cancel" and _all_gone(pids)


def test_time_ends_every_process(tmp_path: Path) -> None:
    t, pids = _tree(tmp_path)
    _started(pids)
    with pytest.raises(subprocess.TimeoutExpired):
        t.wait(2)
    t.close()
    assert _all_gone(pids)


def test_memory_is_counted_together(tmp_path: Path) -> None:
    # 3 processes of ~120 MB: none is over 250 MB, together they are
    t, pids = _tree(tmp_path, work="x=bytearray(120<<20)", mem_mb=250)
    if os.name == "nt":                               # there the allocation itself fails
        t.close()
        pytest.skip("a Job Object refuses the memory instead")
    with pytest.raises(P.Stopped) as e:
        t.wait(60)
    t.close()
    assert e.value.why == "memory" and "250 MB" in str(e.value) and _all_gone(pids)


@pytest.mark.skipif(os.name != "nt", reason="Windows: the system refuses the memory")
def test_memory_refused_by_the_job(tmp_path: Path) -> None:
    code = "x=[]\nwhile 1: x.append(bytearray(10<<20))"
    t = P.Tree(subprocess.Popen([sys.executable, "-c", code], stderr=subprocess.DEVNULL, **P.popen_flags()), mem_mb=300)
    with pytest.raises(P.Stopped) as e:
        t.wait(60)
    t.close()
    assert e.value.why == "memory"


def test_cpu_is_counted_together(tmp_path: Path) -> None:
    t, pids = _tree(tmp_path, work="while 1: pass", cpu_s=3)
    t0 = time.monotonic()
    if os.name == "nt":
        with pytest.raises(P.Stopped):
            t.wait(60)
    else:
        with pytest.raises(P.Stopped) as e:
            t.wait(60)
        assert e.value.why == "cpu"
    t.close()
    assert time.monotonic() - t0 < 30 and _all_gone(pids)


def test_what_is_left_over_ends_with_the_analysis(tmp_path: Path) -> None:
    pids = tmp_path / "pids"
    code = f"import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)'],start_new_session=True);open({str(pids)!r},'w').write(str(p.pid));time.sleep(1.5)"
    t = P.Tree(subprocess.Popen([sys.executable, "-c", code], **P.popen_flags()), mem_mb=4096)
    assert t.wait(30) == 0
    t.close()
    time.sleep(0.3)
    if os.name != "nt" and P._processes().get(int(pids.read_text())):
        time.sleep(1)
    assert not _alive(int(pids.read_text()))


def test_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("DOCUTRACEX_ANALYSIS_MEM_MB", raising=False)
    monkeypatch.setattr(P, "total_ram_mb", lambda: 32768)
    assert P.memory_limit_mb() == 24576 and P.cpu_limit_s(3600) == 7200 and P.cpu_limit_s(None) == 0
    monkeypatch.setattr(P, "total_ram_mb", lambda: 2048)
    assert P.memory_limit_mb() == 4096
    monkeypatch.setenv("DOCUTRACEX_ANALYSIS_MEM_MB", "0")
    assert P.memory_limit_mb() == 0


def test_cancel_in_tasks_ends_a_running_analysis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The whole way: queue → separate process → Cancel → processes gone, the queue goes on."""
    import io

    from docutracex import cases
    from docutracex.config import settings
    from docutracex.tasks import TaskManager
    if os.name == "nt":
        pytest.skip("the stand-in interpreter is a shell script")
    pid = tmp_path / "pid"
    fake = tmp_path / "python"
    fake.write_text(f"#!/bin/sh\nif [ -f {tmp_path}/fast ]; then exit 0; fi\nsetsid sleep 60 & echo $! > {pid}\nwait\n")
    fake.chmod(0o755)
    monkeypatch.setattr(settings, "portable_python", lambda: fake)
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    ids = [cases.create_case(io.BytesIO(b"hola"), f"f{i}.txt", cases_dir=tmp_path / "cases")["analysis_id"] for i in range(2)]
    mgr = TaskManager(max_workers=1)
    a = mgr.submit("analyze", ids[0], "f0.txt", cases_dir=tmp_path / "cases")
    for _ in range(100):
        if pid.is_file() and pid.read_text().strip():
            break
        time.sleep(0.1)
    time.sleep(1.2)
    (tmp_path / "fast").touch()
    assert mgr.cancel(a.id)
    b = mgr.submit("analyze", ids[1], "f1.txt", cases_dir=tmp_path / "cases")
    for _ in range(100):
        if mgr.get(a.id)["state"] == "cancelled" and mgr.get(b.id)["state"] in ("completed", "failed"):
            break
        time.sleep(0.1)
    assert mgr.get(a.id)["state"] == "cancelled" and mgr.get(b.id)["state"] == "completed"
    assert not _alive(int(pid.read_text()))
