"""Programs kept beside the key that opens them: RC4, a password among texts kept as numbers, a field of some settings."""

from __future__ import annotations

import gzip
import json
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

import make_samples as ms
from docutracex import dotnet, hidden
from docutracex.dotnet import cilemu
from docutracex.resolve import keybeside

STAGE = b"https://portal-facturas.example/etapa"


def _sweep(tmp_path: Path, name: str, data: bytes) -> list[dict]:
    original = tmp_path / name
    original.write_bytes(data)
    paths = SimpleNamespace(root=tmp_path, extracted_dir=tmp_path / "extracted", subresult=lambda m: tmp_path / f"{m}.json")
    return hidden.sweep(paths, original, [])


def test_rc4_with_its_key_before_it(tmp_path: Path) -> None:
    (box,) = keybeside.find(ms.rc4_beside_exe())
    assert box["how"].startswith("RC4") and box["data"][:2] == b"MZ" and STAGE in box["data"]
    (got,) = _sweep(tmp_path, "a.exe", ms.rc4_beside_exe())
    assert got["path"].endswith(".exe") and "RC4" in got["finding"]["evidence"]


def test_the_password_is_one_of_the_texts(tmp_path: Path) -> None:
    (box,) = keybeside.find(ms.listed_texts_exe())
    assert box["key"] == "facturajunio" and box["data"][:2] == b"MZ" and STAGE in box["data"]
    assert "NtResumeThread" in box["texts"]
    (got,) = _sweep(tmp_path, "b.exe", ms.listed_texts_exe())
    assert "facturajunio" in got["finding"]["evidence"]


def test_a_field_of_the_settings() -> None:
    r = dotnet.parse(ms.dotnet_settings_field_exe())
    assert dotnet._in_plain(r["resources"])
    how, program, ext = dotnet._json_field(json.dumps({"a": 1, "b": "x" * 2000, "c": ms.base64.b64encode(ms._beside_stage(32)).decode()}).encode())
    assert ext == "exe" and STAGE in program and "'c'" in how[0]
    assert dotnet._json_field(b"{not json") is None and dotnet._json_field(b"[1]") is None
    assert dotnet._plain_program(ms._beside_stage(32)) is None                      # as it is: the other steps report it


def test_the_program_is_asked_for_what_it_brings() -> None:
    asked: list[str] = []
    sig = SimpleNamespace(Rva=1, Signature=SimpleNamespace(value=b""), Flags=SimpleNamespace(mdStatic=True))

    class Fake:
        t = SimpleNamespace(MethodDef=[sig])
        owners: dict = {}
        assemblies: list = []
        capture = frames = steps = limit = t0 = max_seconds = watch_pe = None

        def method_types(self, _sig: bytes) -> tuple[str, list[str]]:
            return "System.Reflection.Assembly", ["System.Object", "System.ResolveEventArgs"]

        def call_def(self, _rid: int, args: list, _depth: int) -> None:
            asked.append(args[1].st["name"])
            self.assemblies.append(b"MZ")
    emu = Fake()
    cilemu._ask_resolvers(emu, ["text", "zx_01, PublicKeyToken=null|App.Resources.resources|a.resources|"], time.monotonic() + 30)
    assert asked == ["zx_01, PublicKeyToken=null"] and emu.assemblies == [b"MZ"] and emu.watch_pe is False
    cilemu._ask_resolvers(emu, ["mscorlib, PublicKeyToken=b77a5c561934e089"], time.monotonic() + 30)       # a reference, not a list
    assert len(asked) == 1


def test_a_slow_program_is_read_once(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []
    monkeypatch.setattr(dotnet, "_SLOW", {})
    monkeypatch.setattr(dotnet, "SLOW_SECONDS", 0.0)
    monkeypatch.setattr(dotnet, "parse", lambda _d: calls.append(1) or {"resources": [{"name": "a", "_data": b"x"}]})
    for _ in range(2):
        r = dotnet._parse_once("sha", b"MZ")
        assert r["resources"][0].pop("_data") == b"x"                               # what the caller takes out is still there the next time
    assert len(calls) == 1


def test_texts_and_arrays_of_the_emulator() -> None:
    emu = cilemu.Emu.__new__(cilemu.Emu)
    arr = cilemu.Arr("u1", 5000, "System.Byte")
    arr.data[:] = os.urandom(5000)
    assert bytes(emu._listed(arr)) == bytes(arr.data)


@pytest.mark.parametrize("make", ["noise", "lists", "one letter", "cut"])
def test_hostile_files_end_soon(make: str) -> None:
    import binkit as bk
    body = {"noise": os.urandom(4 << 20), "lists": b"ff," * 700_000, "one letter": b"A" * (4 << 20), "cut": ms.listed_texts_exe()[0x400:0x9000]}[make]
    t0 = time.monotonic()
    data = bk.pe(bits=64, sections=[(".rodata", body, 0x40000040), (".data", os.urandom(1 << 20), 0xC0000040)])
    assert keybeside.find(data) == [] and keybeside.find(data[:-5000]) == []
    assert time.monotonic() - t0 < 30
    bomb = gzip.compress(b"{" + b" " * (8 << 20) + b"}")
    dotnet._plain_program(bomb)
    dotnet._json_field(b'{"a":' * 50_000)
    assert time.monotonic() - t0 < 40
