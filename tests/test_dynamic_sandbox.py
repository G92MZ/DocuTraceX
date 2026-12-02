"""The run's own sandbox, exercised for real on Linux: seccomp in the runner, namespaces / read-only
filesystem / limits / dropped privileges in the launch chain, the output cap and the removal check."""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from docutracex.dynamic import runs

INSIDE = Path(runs.__file__).with_name("inside.py")
linux = pytest.mark.skipif(sys.platform != "linux" or platform.machine() not in ("x86_64", "aarch64"),
                           reason="seccomp profile is for Linux x86_64 / aarch64")

PROBE = r'''
import ctypes, os, sys
src = open(sys.argv[1]).read()
exec(compile(src[:src.index("CFG_LEN =")], "inside", "exec"), g := {})
libc = ctypes.CDLL(None, use_errno=True)
def e(r):
    return "ok" if r != -1 else os.strerror(ctypes.get_errno())
print("denied", g["SANDBOX"]["seccomp_denied"])
print("mount", e(libc.mount(b"none", b"/mnt", b"tmpfs", 0, None)))
print("unshare", e(libc.unshare(0x10000000)))
print("ptrace", e(libc.ptrace(0, 0, None, None)))
print("clone_newuser", e(libc.syscall(56 if os.uname().machine == "x86_64" else 220, 0x10000000 | 17, 0, 0, 0, 0)))
print("vsock", e(libc.socket(40, 1, 0)))
print("inet", "ok" if libc.socket(2, 1, 0) >= 0 else "blocked")
import threading; t = threading.Thread(target=lambda: None); t.start(); t.join(); print("threads ok")
'''


@linux
def test_seccomp_denies_escape_syscalls_and_keeps_python_working() -> None:
    p = subprocess.run([sys.executable, "-c", PROBE, str(INSIDE)], capture_output=True, text=True, timeout=60, check=False)
    out = dict(line.split(" ", 1) for line in p.stdout.splitlines())
    assert int(out["denied"]) >= 30 and out["threads"] == "ok", p.stderr
    assert out["inet"] == "ok"
    for k in ("mount", "unshare", "ptrace", "clone_newuser", "vsock"):
        assert out[k] == "Operation not permitted", (k, out)


def _chain_works() -> bool:
    if sys.platform != "linux" or os.geteuid() != 0 or not all(shutil.which(x) for x in ("unshare", "setpriv", "prlimit")):
        return False
    try:
        import pwd
        pwd.getpwnam(runs.WORKER)
    except KeyError:
        return False
    return subprocess.run(["unshare", "--net", "--mount", "--pid", "--fork", "true"], capture_output=True, check=False).returncode == 0


@pytest.mark.skipif(not _chain_works(), reason="needs root, util-linux and the dtx user (true inside WSL)")
def test_launch_chain_isolates_the_runner() -> None:
    c = runs.command("wsl.exe", "dtx-run-x", "pe")
    chain = c[c.index("--exec") + 1:]
    script = ("id -u; touch /etc/x 2>&1 | grep -c Read-only; touch /tmp/ok && echo tmp; "
              "grep -c ':' /proc/net/dev; grep NoNewPrivs /proc/self/status; grep CapEff /proc/self/status; "
              "grep 'Max processes' /proc/self/limits")
    chain = chain[:chain.index(runs.PYTHON["pe"])] + ["sh", "-c", script]
    p = subprocess.run(chain, capture_output=True, text=True, timeout=60, check=False)
    lines = p.stdout.splitlines()
    assert lines[0] != "0" and lines[1] == "1" and lines[2] == "tmp", p.stdout + p.stderr
    assert lines[3] == "1"                                   # only lo in the network namespace
    assert lines[4].split()[-1] == "1" and lines[5].split()[-1] == "0000000000000000" and "512" in lines[6]


def test_command_shape() -> None:
    c = runs.command("wsl.exe", "dtx-run-x", "elf")
    i = c.index("--exec")
    assert c[i + 1:i + 9] == ["unshare", "--net", "--mount", "--pid", "--ipc", "--uts", "--fork", "--mount-proc"]
    assert "mount -o remount,bind,ro /;" in runs.SETUP and "--bounding-set=-all" in c and c[-3] == runs.PYTHON["elf"]
    assert "dtx-nowsl /run/WSL" in runs.SETUP and c[c.index("env"):c.index("env") + 2] == ["env", "-i"]


def test_output_flood_is_killed(monkeypatch) -> None:
    monkeypatch.setattr(runs, "MAX_OUTPUT", 1 << 20)
    proc = subprocess.Popen([sys.executable, "-c", "import sys\nwhile True: sys.stdout.buffer.write(b'x' * 65536)"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out = {"state": "", "error": "", "stderr": "", "result": None}
    runs._talk(proc, b"", out, 600, None, None, lambda: None, lambda: None)
    assert out["state"] == "failed" and "more than 1 MB" in out["error"] and proc.poll() is not None


def test_leftover_copy_is_reported(tmp_path) -> None:
    def run(args):
        if "--list" in args:
            return 0, b"  NAME  STATE  VERSION\n  dtx-run-abc  Stopped  2\n"
        return 1, b""
    warnings: list[str] = []
    runs._destroy("dtx-run-abc", tmp_path / "gone", run, "wsl.exe", [], warnings)
    assert warnings and "wsl --unregister dtx-run-abc" in warnings[0]


def test_ctypes_available() -> None:
    assert ctypes.CDLL(None) is not None
