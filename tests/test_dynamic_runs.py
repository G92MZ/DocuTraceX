"""A dynamic run end to end with wsl.exe simulated: the runner script really runs (under a stub speakeasy),
the stop signal really reaches it, and the disposable distro is always destroyed."""

from __future__ import annotations

import hashlib
import json
import os
import signal
import subprocess
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_dynamic_hardening import HARDENED, OPEN

from docutracex.dynamic import images, runs

STUB = '''
import json, time
class Speakeasy:
    def __init__(self, config=None, exit_event=None):
        self.ev, self.calls = exit_event, []
    def load_shellcode(self, data=None, arch=None, filename=None):
        self.data = data; return 0x1000
    def load_module(self, data=None, filename=None):
        self.data = data; return "mod"
    def _go(self):
        while self.data.startswith(b"LOOP") and not self.ev.is_set():
            time.sleep(0.05)
        self.calls.append({"api_name": "kernel32.WriteFile", "args": ["factura-2026-0187.txt"]})
    run_shellcode = lambda self, a: self._go()
    run_module = lambda self, m: self._go()
    def get_json_report(self):
        return json.dumps({"runs": [{"events": self.calls}]})
    def create_file_archive(self):
        return b"PK"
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
    manifest = {"distro": "dtx-sandbox", "file": tar.name, "path": str(tar),
                "sha256": hashlib.sha256(b"image").hexdigest(), "created": "2026-12-02T00:00:00Z"}
    tar.with_suffix(".json").write_text(json.dumps(manifest))
    return tmp_path


class Wsl:
    """wsl.exe: --import registers a distro, -d … sh -c answers the checks, pkill sends SIGUSR1 for real."""

    def __init__(self, checks=HARDENED):
        self.checks, self.distros, self.calls, self.proc = checks, set(), [], None

    def run(self, args):
        self.calls.append(args[1:])
        a = args[1:]
        if a[0] == "--list":
            rows = "".join(f"  {d}  {'Running' if d == 'Ubuntu' else 'Stopped'}  2\n" for d in sorted(self.distros))
            return 0, ("  NAME  STATE  VERSION\n" + rows).encode()
        if a[0] == "--import":
            self.distros.add(a[1])
        elif a[0] == "--unregister":
            self.distros.discard(a[1])
        elif "unshare" in a and "setpriv" in a:
            from test_dynamic_hardening import SANDBOX_OK
            return 0, SANDBOX_OK.encode()
        elif "pkill" in a and self.proc:
            os.kill(self.proc.pid, signal.SIGUSR1)
        elif "sh" in a:
            return 0, self.checks.encode()
        return 0, b""

    def popen(self, stub_dir):
        def p(args):
            assert args[1:8] == ["-d", args[2], "-u", "root", "--cd", "/tmp", "--exec"]
            assert args[8:10] == ["unshare", "--net"] and "--mount" in args and "--reuid=dtx" in args and "--no-new-privs" in args
            self.calls.append(args[1:])
            env = dict(os.environ, PYTHONPATH=str(stub_dir))
            self.proc = subprocess.Popen([sys.executable, "-c", args[-1]], stdin=subprocess.PIPE,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            return self.proc
        return p


def _go(env, w, data=b"\x31\xc0\xc3", **kw):
    return runs.execute(data, "factura.bin", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe", **kw)


def test_run_reports_and_destroys_the_copy(env) -> None:
    w = Wsl()
    r = _go(env, w)
    assert r["state"] == "done" and not r["error"], (r["error"], r["stderr"][-800:])
    assert r["result"]["tool"] == "speakeasy" and r["result"]["report"]["runs"][0]["events"][0]["api_name"] == "kernel32.WriteFile"
    d = r["distro"]
    assert d.startswith("dtx-run-") and not w.distros
    imp = next(c for c in w.calls if c[0] == "--import")
    assert imp[1] == d and imp[-2:] == ["--version", "2"]
    tail = [c for c in w.calls if c[0] in ("--terminate", "--unregister", "--shutdown")][-3:]
    assert tail == [["--terminate", d], ["--unregister", d], ["--shutdown"]]
    assert not (env / "images" / "runs" / d[len("dtx-run-"):]).exists()


def test_stop_keeps_what_was_seen(env) -> None:
    w, cancel, seen = Wsl(), threading.Event(), []

    def prog(p):
        seen.append(p)
        if p["phase"] == "running":                 # Stop once the sample is running
            cancel.set()
    r = _go(env, w, b"LOOP" * 4, cancel=cancel, on_progress=prog)
    assert r["state"] == "stopped" and r["result"]["stopped"] and r["result"]["report"]["runs"][0]["events"]
    phases = [p["phase"] for p in seen]
    assert phases[:4] == ["verifying the image", "listing WSL distros", "importing the disposable copy",
                          "checking the copy"] and "running" in phases and not w.distros
    assert any(x.startswith("importing the disposable copy: ") for x in r["log"])


def test_stop_while_preparing_never_runs_the_sample(env) -> None:
    w, cancel = Wsl(), threading.Event()

    def prog(p):
        if p["phase"] == "importing the disposable copy":
            cancel.set()
    r = _go(env, w, cancel=cancel, on_progress=prog)
    assert r["state"] == "stopped" and "never ran" in r["error"] and w.proc is None and not w.distros


def test_image_hash_is_cached_until_the_file_changes(env) -> None:
    from docutracex.dynamic import images
    img = runs.pick_image()
    assert images.verify(img) == (True, "full SHA-256 check")
    assert images.verify(img) == (True, "unchanged since its last full check")
    Path(img["path"]).write_bytes(b"imagX")                      # same size, new content and mtime
    assert images.verify(img) == (False, "SHA-256 mismatch")


def test_tampered_image_is_refused(env) -> None:
    (env / "images" / "dtx-sandbox-1.tar").write_bytes(b"imagf")
    w = Wsl()
    r = _go(env, w)
    assert r["state"] == "failed" and "no longer matches" in r["error"] and not w.calls


def test_copy_failing_checks_never_runs_the_sample(env) -> None:
    w = Wsl(OPEN)
    r = _go(env, w)
    assert r["state"] == "failed" and "checks" in r["error"] and w.proc is None and not w.distros


def test_kinds_and_orphans(env) -> None:
    assert runs.kind_of(b"MZ\x90") == "pe" and runs.kind_of(b"\x7fELF") == "elf" and runs.kind_of(b"\xfc\xe8") == "shellcode"
    w = Wsl()
    w.distros |= {"dtx-run-abc", "Ubuntu"}
    assert runs.cleanup_orphans(w.run, "wsl.exe") == ["dtx-run-abc"] and w.distros == {"Ubuntu"}


def test_other_running_distros_are_a_warning(env) -> None:
    w = Wsl()
    w.distros.add("Ubuntu")
    r = _go(env, w)
    assert r["state"] == "done" and any("Ubuntu" in x and "share the WSL VM" in x for x in r["warnings"])


def test_import_and_unregister_use_the_long_runner(env) -> None:
    w = Wsl()
    long_calls = []

    def long_run(args):
        long_calls.append(args[1])
        return w.run(args)
    r = runs.execute(b"\x31\xc0\xc3", "factura.bin", run=w.run, popen=w.popen(env / "stub"), exe="wsl.exe",
                     long_run=long_run)
    assert r["state"] == "done" and long_calls == ["--import", "--terminate", "--unregister", "--shutdown"]


def test_only_wslconfig_warnings_reach_the_run(env, monkeypatch) -> None:
    from docutracex.dynamic import hardening
    real = hardening.check

    def check(name, run=None, exe=None, wslconfig=None):
        r = real(name, run, exe, wslconfig)
        r["checks"] += [{"id": "shared", "label": "/mnt/wsl", "ok": False, "warn": True, "detail": "mounted"},
                        {"id": "host:gui", "label": "WSLg off", "ok": False, "warn": True, "detail": "true"}]
        return r
    monkeypatch.setattr(hardening, "check", check)
    r = _go(env, Wsl())
    assert r["state"] == "done" and "WSL (global): WSLg off: true" in r["warnings"]
    assert not any("mnt/wsl" in w for w in r["warnings"])


def test_unknown_types_are_not_emulated_as_shellcode() -> None:
    assert runs.kind_of(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "factura.msi") == "msi"     # its custom actions
    assert runs.kind_of(b"PK\x03\x04rest", "factura.apk") == "unsupported"
    assert runs.kind_of(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "x") == "unsupported"
    assert runs.kind_of(b"@echo off\r\nstart x.exe\r\n", "run") == "unsupported"
    assert runs.kind_of(b"\xfc\x48\x83\xe4\xf0\xe8", "x") == "shellcode"
    assert runs.kind_of(b"plain text that is really shellcode?", "payload.bin") == "shellcode"
    out = runs._execute(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "factura.ole", image=None, exe="wsl.exe",
                        run=lambda a: (_ for _ in ()).throw(AssertionError("no WSL call")),
                        long_run=lambda a: (_ for _ in ()).throw(AssertionError("no WSL call")))
    assert out["state"] == "not_supported" and ".bin" in out["error"]
    out = runs._execute(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "factura.msi", image=None, exe="wsl.exe",
                        run=lambda a: (_ for _ in ()).throw(AssertionError("no WSL call")),
                        long_run=lambda a: (_ for _ in ()).throw(AssertionError("no WSL call")))
    assert out["state"] == "not_supported" and "msiexec itself is not in the sandbox" in out["error"]


def test_vbe_sample_runs_in_the_evaluator() -> None:
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import zipcrypto
    z = Path(__file__).resolve().parents[1] / "samples" / "samples.zip"
    assert runs.kind_of(zipcrypto.read(z, "vbscript/sample_plain_named.vbe"), "sample_plain_named.vbe") == "vbs"


def test_a_macho_is_not_emulated_as_shellcode() -> None:
    import zipfile
    from pathlib import Path as _P
    with zipfile.ZipFile(_P(__file__).resolve().parent.parent / "samples" / "samples.zip") as z:
        macho = z.read("other/sample_macho_factura.macho", pwd=b"infected")
    for name in ("factura", "factura.macho", "payload.bin"):
        assert runs.kind_of(macho, name) == "unsupported"
    assert runs.kind_of(b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\0" * 64, "factura") == "unsupported"   # universal
    out = runs._execute(macho, "factura", image=None, exe="wsl.exe",
                        run=lambda a: (_ for _ in ()).throw(AssertionError("no WSL call")),
                        long_run=lambda a: (_ for _ in ()).throw(AssertionError("no WSL call")))
    assert out["state"] == "not_supported" and "macOS program (Mach-O)" in out["error"] and "Not covered" in out["error"]


def test_a_copy_whose_network_is_still_on_is_checked_again(env, monkeypatch) -> None:
    """WSL can answer before the boot command has turned the network off: looked at again, never run without passing."""
    monkeypatch.setattr(runs, "RECHECK_WAIT", 0)
    late = HARDENED.replace("@@links\n", "@@links\neth0 up\n")
    assert late != HARDENED

    class Late(Wsl):
        def __init__(self, n):
            super().__init__()
            self.left = n

        def run(self, args):
            if "sh" in args and "unshare" not in args and self.left:
                self.left -= 1
                self.calls.append(args[1:])
                return 0, late.encode()
            return super().run(args)
    w = Late(1)
    r = _go(env, w)
    assert r["state"] == "done" and any("looking again" in x and "eth0" in x for x in r["log"]), r["error"]
    w = Late(99)
    r = _go(env, w)
    assert r["state"] == "failed" and w.proc is None and not w.distros
    assert "No network (interfaces up: eth0)" in r["error"] and "/mnt/wsl" not in r["error"]
    assert [c[0] for c in w.calls].count("--terminate") == 2           # started again once, then destroyed


def test_a_loop_that_only_counts_instructions_is_noticed(monkeypatch) -> None:
    from docutracex.dynamic import queue
    monkeypatch.setattr(runs, "STALL", 0.5)
    code = ("import json, sys, time\nsys.stdin.buffer.read()\n"
            "for i in range(8):\n    print('@@DTX progress ' + json.dumps({'phase': 'running', 'calls': 0,"
            " 'instructions': i * 1000 + 1}), flush=True)\n    time.sleep(0.2)\n"
            "print('@@DTX result {}', flush=True)\n")
    proc = subprocess.Popen([sys.executable, "-c", code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, seen = {"state": "", "error": ""}, []
    runs._talk(proc, b"x", out, 30, None, seen.append, lambda: None, lambda: None)
    assert any("quiet" in p for p in seen) and not any("stalled" in p for p in seen)
    assert any("No new API call" in w for w in out["warnings"])
    assert "no new API call for" in queue.detail({"phase": "running", "elapsed": 200, "calls": 0, "instructions": 9, "quiet": 130})
