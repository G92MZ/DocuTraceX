"""The servers of Formbook, out of its own decryption routines on an emulated CPU (docutracex/emulation/formbook*.py)."""

from __future__ import annotations

import struct
import sys
import time
from pathlib import Path

import pytest

from docutracex import appsettings
from docutracex.c2 import modern
from docutracex.emulation import decrypt, formbook, formbook_worker

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import make_samples as ms  # noqa: E402

needs = pytest.mark.skipif(not decrypt.available(), reason="Unicorn not installed")


@pytest.fixture()
def on(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    monkeypatch.setattr(formbook, "allowed", lambda: "")
    monkeypatch.setattr(formbook, "_done", {})


def test_the_cipher_and_its_masks() -> None:
    key = bytes(range(20))
    sealed = ms._formbook_seal(b"www.factura-sync.example", key)
    assert formbook_worker.cipher(sealed, key) == b"www.factura-sync.example" and formbook_worker.cipher(b"", key) == b""
    assert formbook_worker.masked(key) == key and formbook_worker.masked(formbook_worker.masked(key, 0x11223344, 7), 0x11223344, 7) == key


@needs
def test_the_sample_gives_its_server_and_its_decoys(on: None) -> None:
    got = modern.formbook(ms.formbook_layers_exe())
    assert got and got["family"] == "Formbook / XLoader" and got["kind"] == "stealer" and got["confidence"] == "high"
    assert got["c2"] == ["www.factura-sync.example"] and got["summary"]["C2"] == ["www.factura-sync.example"]
    decoys = got["fields"]["decoys"].split(", ")
    assert len(decoys) == 64 and "aceros-alba.example" in decoys
    assert "64 more names" in got["summary"]["Decoys"] and not any(d in got["c2"] for d in decoys)


def test_turned_off_it_says_so_and_runs_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(formbook.subprocess, "run", lambda *a, **k: pytest.fail("it ran"))
    old = appsettings.emulate_decryption()
    try:
        appsettings.set_emulate_decryption(False)
        got = modern.formbook(ms.formbook_layers_exe())
    finally:
        appsettings.set_emulate_decryption(old)
    assert got and got["kind"] == "indicators" and not got["c2"] and "turned off in Settings" in got["summary"]["Servers"]


@needs
def test_another_version_is_still_recognised(on: None) -> None:
    got = modern.formbook(ms.formbook_shape_exe())
    assert got and got["kind"] == "indicators" and not got["c2"] and "decrypts itself in another way" in got["summary"]["Servers"]


def _with_entry(code: str) -> bytes:
    d = ms.formbook_shape_exe()
    return d[:0x200] + bytes.fromhex(code) + d[0x200 + len(code) // 2:]


@needs
@pytest.mark.parametrize(("name", "code"), [
    ("a loop without end", "ebfe"),
    ("an interrupt", "cd2e"),
    ("a system call", "0f34"),
    ("memory that is not there", "a100000050"),
    ("writes over the stack for ever", "50ebfd"),
])
def test_what_stops_it(name: str, code: str) -> None:
    t = time.monotonic()
    got = formbook_worker.solve(_with_entry(code), 3)
    assert got["stage"] == "nothing" and not got["server"] and time.monotonic() - t < 12, name


@needs
def test_memory_it_may_ask_for_is_bounded() -> None:
    d = ms.formbook_layers_exe()
    size = d.index(b"\xc7\x45\xf8") + 3
    assert formbook_worker.solve(d[:size] + struct.pack("<I", 0x7FFFFFFF) + d[size + 4:], 10)["stage"] == "nothing"


@needs
def test_a_program_cut_short_does_not_fail(on: None) -> None:
    d = ms.formbook_layers_exe()
    for n in (0x400, 0x1000, 0x2400):
        got = formbook.servers(d[:n], 20)
        assert not got["server"] and got["stage"]


@needs
def test_the_time_is_for_the_whole_program() -> None:
    t = time.monotonic()
    formbook_worker.solve(ms.formbook_layers_exe(), 0.02)
    assert time.monotonic() - t < 8
