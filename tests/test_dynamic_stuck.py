"""A run that stops answering: the task says so, Stop reaches an emulator stuck in native code, and when even
that does not end it, the runner still reports what was seen."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_runs import Wsl

from docutracex.dynamic import images, queue, runs, sandbox, trace

pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="the runner prefix installs seccomp (Linux)")

STUB = '''
import json, threading, time
MODE = open(__file__.rsplit("/", 1)[0] + "/mode").read().strip()
class _Eng:
    def __init__(self):
        self.native = threading.Event()
    def stop(self):
        if MODE == "native":
            self.native.set()
class _Emu:
    def __init__(self):
        self.emu_eng = _Eng()
class _Mod:
    def get_exports(self):
        return []
class Speakeasy:
    def __init__(self, config=None, exit_event=None):
        self.emu, self.ev = _Emu(), exit_event
    def load_shellcode(self, data=None, arch=None, filename=None):
        return 0x1000
    def run_shellcode(self, addr):
        if MODE == "slow":
            time.sleep(5)
        else:                       # "native" / "hung": exit_event is never looked at, like code in unicorn's loop
            threading.Event().wait() if MODE == "hung" else self.emu.emu_eng.native.wait()
    def get_json_report(self):
        return json.dumps({"runs": [{"events": [{"api_name": "kernel32.VirtualAlloc", "args": []}]}]})
    def create_file_archive(self):
        return b""
'''


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    images.set_images_dir(str(tmp_path / "images"))
    stub = tmp_path / "stub" / "speakeasy"
    stub.mkdir(parents=True)
    (stub / "__init__.py").write_text(STUB)
    (stub / "config.py").write_text("def get_default_config_dict():\n    return {'limits': {}}\n")
    tar = tmp_path / "images" / "dtx-sandbox-1.tar"
    tar.write_bytes(b"image")
    tar.with_suffix(".json").write_text(json.dumps({"distro": "dtx-sandbox", "file": tar.name, "path": str(tar),
                                                    "sha256": hashlib.sha256(b"image").hexdigest(),
                                                    "created": "2026-12-02T00:00:00Z"}))
    return tmp_path


def _run(env, mode, stop_after=None, **kw):
    (env / "stub" / "speakeasy" / "mode").write_text(mode)
    w, cancel, seen = Wsl(), threading.Event(), []
    if stop_after is not None:
        threading.Timer(stop_after, cancel.set).start()
    r = runs.execute(b"\x31\xc0\xc3", "factura.bin", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe",
                     cancel=cancel, on_progress=seen.append, **kw)
    return r, seen


def test_not_responding_is_shown_and_noted(env, monkeypatch) -> None:
    monkeypatch.setattr(runs, "STALL", 1)
    r, seen = _run(env, "slow")
    assert r["state"] == "done", (r["error"], r["stderr"][-800:])
    stalled = [p for p in seen if p.get("stalled")]
    assert stalled and "no progress" in queue.detail(stalled[-1])
    assert any("No visible progress" in w for w in r["warnings"])


def test_stop_reaches_an_emulator_inside_native_code(env) -> None:
    t0 = time.monotonic()
    r, _ = _run(env, "native", stop_after=3)
    assert r["state"] == "stopped" and r["result"]["stopped"], (r["error"], r["stderr"][-800:])
    assert not r["result"].get("rescued") and time.monotonic() - t0 < 20


def test_a_hung_emulator_still_reports_what_it_saw(env, monkeypatch) -> None:
    monkeypatch.setattr(runs, "RESCUE", 1)
    r, _ = _run(env, "hung", stop_after=3, memdump=True)
    assert r["state"] == "stopped", (r["error"], r["stderr"][-800:])
    res = r["result"]
    assert res["partial"] and "did not stop within 1 s" in res["rescued"] and "skipped" in res["memdump_error"]
    assert res["report"]["runs"][0]["events"][0]["api_name"] == "kernel32.VirtualAlloc"
    assert any(w.startswith("Partial result") for w in r["warnings"])
    assert "did not stop" in trace.build(res, env / "t")["partial"]


def _can_isolate() -> bool:
    return (sys.platform == "linux" and os.geteuid() == 0 and all(map(shutil.which, ("unshare", "setpriv", "prlimit", "pkill")))
            and subprocess.run(["unshare", "--net", "--mount", "--pid", "--ipc", "--uts", "--fork", "--mount-proc", "true"],
                               capture_output=True, check=False).returncode == 0)


@pytest.mark.skipif(not _can_isolate(), reason="needs root and namespaces")
def test_stop_does_not_end_the_parent_of_the_runner(env, monkeypatch) -> None:
    """The whole chain of a run (unshare … setpriv … python), not only the runner: Stop used to end unshare too,
    and wsl.exe with it, so the run was left without a result."""
    monkeypatch.setattr(sandbox, "WORKER", "daemon")
    stub = Path("/var/tmp") / f"dtx-stub-{os.getpid()}"       # not in /tmp: each run gets its own
    shutil.copytree(env / "stub", stub)
    (stub / "speakeasy" / "mode").write_text("native")
    subprocess.run(["chmod", "-R", "a+rX", str(stub)], check=True)
    w, cancel, ended = Wsl(), threading.Event(), []

    def run(args):
        if "pkill" in args:                                   # the real one, with the arguments of the app
            return subprocess.run(args[args.index("--exec") + 1:], check=False).returncode, b""
        return w.run(args)

    def popen(args):
        argv = args[args.index("--exec") + 1:]
        argv[-3] = sys.executable
        at = argv.index("env") + 2
        argv[at:at] = [f"PYTHONPATH={stub}"]
        ended.append(subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        return ended[0]

    try:
        threading.Timer(4, cancel.set).start()
        r = runs.execute(b"\x31\xc0\xc3", "factura.bin", run=run, popen=popen, exe="wsl.exe", cancel=cancel)
    finally:
        shutil.rmtree(stub, ignore_errors=True)
    assert ended[0].returncode == 0
    assert r["state"] == "stopped" and r["result"]["stopped"], (r["error"], r["stderr"][-800:])
