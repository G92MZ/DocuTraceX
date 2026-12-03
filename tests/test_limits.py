"""Memory / CPU limits on external tools (GoReSym, rizin, the Garble emulator), enforced by the system."""
from __future__ import annotations

import ctypes
import os
import subprocess
import sys

import pytest

from docutracex import limits, toolrun

POSIX = pytest.mark.skipif(os.name != "posix", reason="rlimits (Linux / macOS); Windows uses a Job Object")


def test_windows_structures_have_the_sizes_of_the_x64_api() -> None:
    # JOBOBJECT_BASIC_LIMIT_INFORMATION and JOBOBJECT_EXTENDED_LIMIT_INFORMATION on 64-bit Windows
    if ctypes.sizeof(ctypes.c_void_p) == 8:
        assert ctypes.sizeof(limits._BasicLimit) == 64
        assert ctypes.sizeof(limits._ExtendedLimit) == 144


def test_defaults_from_the_environment(monkeypatch) -> None:
    assert limits.default("go").mem_mb == 2048
    monkeypatch.setenv("DOCUTRACEX_GO_MEM_MB", "512")
    monkeypatch.setenv("DOCUTRACEX_GO_CPU_S", "0")
    d = limits.default("go")
    assert (d.mem_mb, d.cpu_s) == (512, 0)


@POSIX
def test_memory_limit_stops_a_greedy_tool() -> None:
    code = "b = bytearray(700 * 1024 * 1024); print('allocated')"
    rec = toolrun.run([sys.executable, "-c", code], "greedy", timeout=60, limits=limits.Limits(mem_mb=256))
    assert rec["limit_hit"] == "memory" and "memory limit (256 MB)" in rec["error"]
    assert "allocated" not in rec.get("output", "")
    assert rec["limits"]["mem_mb"] == 256 and "rlimit" in rec["limits"]["how"]


@POSIX
def test_cpu_limit_stops_a_busy_loop() -> None:
    rec = toolrun.run([sys.executable, "-c", "while True: pass"], "busy", timeout=60, limits=limits.Limits(cpu_s=1))
    assert rec["limit_hit"] == "cpu" and rec["duration_s"] < 30


def test_wall_clock_and_normal_run() -> None:
    rec = toolrun.run([sys.executable, "-c", "import time; time.sleep(30)"], "slow", timeout=1,
                      limits=limits.Limits(mem_mb=512, cpu_s=60))
    assert rec["limit_hit"] == "time" and rec["timed_out"]
    rec = toolrun.run([sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"], "ok", timeout=30,
                      input_text="hola", limits=limits.Limits(mem_mb=512, cpu_s=60))
    assert rec["returncode"] == 0 and rec["output"].strip() == "HOLA" and not rec.get("limit_hit")


def test_watchdog_alone_when_the_system_limit_is_off(monkeypatch) -> None:
    monkeypatch.setattr(limits, "_preexec", lambda lim: (lambda: None))     # as if rlimits were unavailable
    lp = limits.spawn([sys.executable, "-c", "b = bytearray(600 * 1024 * 1024); b[::4096] = b'x' * len(b[::4096]); "
                       "import time; time.sleep(20)"], limits.Limits(mem_mb=200), stdout=subprocess.PIPE,
                      stderr=subprocess.PIPE)
    _out, err, timed_out = limits.communicate(lp, 40)
    assert limits.cause(lp, timed_out, err) == "memory"


@POSIX
def test_an_emulator_fits_its_default_and_a_failed_reservation_is_memory() -> None:
    pytest.importorskip("unicorn")
    code = ("import unicorn; u = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64); "
            "u.mem_map(0x10000, 0x100000); print('ok')")
    rec = toolrun.run([sys.executable, "-I", "-c", code], "emu", timeout=60, limits=limits.default("emu"))
    assert rec["output"].strip() == "ok", rec
    rec = toolrun.run([sys.executable, "-I", "-c", code], "emu", timeout=60, limits=limits.Limits(mem_mb=512))
    assert rec["limit_hit"] == "memory"
