"""The texts of Go programs: which function uses each one, the ones that Garble encrypts, and what they say."""

from __future__ import annotations

import io
import json
import re
import struct
import time
from pathlib import Path

import make_samples as ms
import pytest

from docutracex.c2 import golang_c2
from docutracex.codeanalysis import case, garble
from docutracex.golang import binfmt, detect, telltales, uses


def _names(data: bytes) -> tuple[dict, list]:
    r = detect.identify(data)
    return r, case.go_names(data, r)


def test_the_function_that_uses_each_text() -> None:
    data = ms.go_aurora_elf()
    r, names = _names(data)
    (hit,) = uses.texts(data, names, re.compile(r"[\d.]+:\d+"), uses.module_of(r))
    assert hit["text"] == "203.0.113.24:8081" and hit["function"] == "main.ConnectToServer" and hit["calls"] == ["net.Dial"]
    assert uses.texts(data, names, re.compile(r"[\d.]+:\d+"), only=re.compile("PS_SH")) == []


def test_arm_and_arm64_code() -> None:
    text, va, at = b"198.51.100.14:9100", 0x10000, 0x10100
    arm = struct.pack("<II", 0xE59F0000, at)                                     # the address, beside the code
    assert (4, at) in uses._pointers(arm, va, "arm")
    arm64 = struct.pack("<III", 0x90000000, 0x91000000 | 0x100 << 10, 0xD2800001 | len(text) << 5)      # adrp x0 ; add x0, x0, #0x100 ; mov x1, #18
    assert uses._pointers(arm64, va, "arm64") == [(4, at)] and uses._lengths(arm64, 4, "arm64")[0] == len(text)


def test_the_function_table_without_its_mark() -> None:
    data = ms.go_garble_texts_elf()
    r, names = _names(data)
    assert r["pclntab"]["disguised"] and r["state"] in ("Likely", "Confirmed") and r["traits"]["garble"]
    assert "main.main" in {n["name"] for n in names}
    assert detect._disguised(bytes(range(256)) * 400) is None


@pytest.mark.skipif(not garble.available(), reason="Unicorn not installed")
def test_texts_that_garble_encrypts_inside_the_function() -> None:
    data = ms.go_garble_texts_elf()
    _r, names = _names(data)
    assert b"Login Data" not in data and b"192.0.2.87" not in data
    got = {t["value"]: t for t in garble.inline(data, binfmt.parse(data), names)}
    assert len(got) == 17 and got["Login Data"]["function"] == "kQ7xMpR2.Zt9LwA3b"
    assert got["http://192.0.2.87:8087/upload"]["function"] == "main.main"
    assert garble.inline(data, binfmt.parse(data), []) == []


def test_half_rebuilt_copies_are_dropped(monkeypatch: pytest.MonkeyPatch) -> None:
    data = ms.go_garble_texts_elf()
    _r, names = _names(data)
    maker = next((f["start"] for f in names if f["name"] == "runtime.slicebytetostring"), 0)

    def emulate(job: dict, _timeout: int) -> tuple[list, dict]:
        call = job["sites"][0][0]
        return [[call, b"SystemRoot".hex(), 3, 100, maker], [call, b"SOstemRoot".hex(), 1, 100, maker], [call, b"hv_kvp.sys".hex(), 1, 200, maker], [call, b"hv_pci.sys".hex(), 1, 300, maker]], {}
    monkeypatch.setattr(garble, "_emulate", emulate)
    monkeypatch.setattr(garble, "available", lambda: True)
    assert {t["value"] for t in garble.inline(data, binfmt.parse(data), names)} == {"SystemRoot", "hv_kvp.sys", "hv_pci.sys"}


@pytest.mark.parametrize(("make", "family", "server"), [
    (ms.go_aurora_elf, "Aurora Stealer", "203.0.113.24:8081"), (ms.go_titan_elf, "Titan Stealer", "203.0.113.61"),
    (ms.go_ech0raix_elf, "eCh0raix", "http://" + "invoice" * 8 + ".onion/api/keys")])
def test_families_that_keep_the_names_of_their_functions(tmp_path: Path, make, family: str, server: str) -> None:
    p = tmp_path / "sample"
    p.write_bytes(make())
    (cfg,) = golang_c2.extract(p, p.read_bytes())
    assert cfg["family"] == family and cfg["c2"] == [server] and cfg["confidence"] == "high"
    if family == "Titan Stealer":
        assert cfg["summary"]["Panel user"] == "facturas" and cfg["summary"]["Sites it looks for"] == "bank.example,mail.example"
    if family == "eCh0raix":
        assert cfg["summary"]["Reaches it through"] == ["socks5://198.51.100.14:9100"]


def test_the_port_beside_the_host(monkeypatch: pytest.MonkeyPatch) -> None:
    code = b"\x62\x51\x50\x00\x89\x44\x24\x04\xc7\x44\x24\x08\x0c\x00\x00\x00\xc7\x44\x24\x0c" + struct.pack("<I", 5000)

    class Flat:
        def va_to_off(self, va: int) -> int:
            return va
    monkeypatch.setattr(binfmt, "parse", lambda _d: Flat())
    assert golang_c2._port_beside(code, {}, 0, 12) == 5000


def test_ordinary_addresses_are_not_a_server(tmp_path: Path) -> None:
    """A public resolver, this computer, a version and the default of an option that nothing connects to."""
    p = tmp_path / "tool"
    p.write_bytes(ms._go_program([("main.main", [("text", "1.1.1.1"), ("call", "net.Dial"), ("text", "127.0.0.1:8080"), ("call", "net.Dial")]),
                                  ("main.flags", [("text", "203.0.113.9:443"), ("call", "fmt.Println"), ("text", "10.0.0.1"), ("call", "fmt.Println")])]))
    assert golang_c2.extract(p, p.read_bytes()) == []


def test_one_text_proves_nothing() -> None:
    def read(*texts: str) -> set[str]:
        return {f["rule"] for f in telltales.read([{"text": t, "function": "main.x"} for t in texts], "x")}
    assert read("Login Data", "Cookies", "wireshark", "vmtoolsd", "MetaMask", "^[a-f0-9]{40}$", "discord.com") == set()
    assert read("Login Data", "Web Data", "key4.db", "logins.json") == {"go:takes_browser_data"}
    assert read("/hvnc/start") == {"go:hidden_desktop"}


def test_hostile_files_end_soon() -> None:
    head = struct.pack("<IBBBB8Q", 0x1234, 0, 0, 1, 8, 1_999_999, 3, 0, 72, 80, 90, 100, 200)
    good = bytearray(ms.go_garble_texts_elf())
    for blob in (head * 60_000, b"\x01\x00\x00\x00\x00\x00\x01\x08" * 400_000, bytes(good[:20_000]), bytes(good[:64]) + good[200:]):
        t0 = time.monotonic()
        data = b"\x7fELF" + blob[4:]
        r = detect.identify(data)
        names = case.go_names(data, r)
        uses.texts(data, names, telltales.WANTED, shortest=True)
        garble.inline(data, binfmt.parse(data), names, seconds=5)
        assert time.monotonic() - t0 < 30
    t0 = time.monotonic()
    for evil in ("[" * 400, "(" * 400, "\\" * 400, "a" * 400, "1." * 200, "socks5://" * 40):
        telltales.WANTED.fullmatch(evil)
        golang_c2._BARE.fullmatch(evil)
        telltales.read([{"text": evil, "function": "f"}], "x")
    assert time.monotonic() - t0 < 2


@pytest.mark.skipif(not garble.available(), reason="Unicorn not installed")
def test_a_case_shows_them(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import analyze, cases
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    monkeypatch.setattr(settings, "goresym_executable", lambda: None)
    monkeypatch.setenv("DOCUTRACEX_AUTO_MODULES", "c2")
    root = tmp_path / cases.create_case(io.BytesIO(ms.go_garble_texts_elf()), "invoice-sync", cases_dir=tmp_path)["analysis_id"]
    analyze.analyze_case(root)
    go = json.loads((root / "results" / "golang.json").read_text(encoding="utf-8"))
    assert len(go["objects"][0]["hidden_texts"]) == 17
    assert {"go:hidden_texts", "go:takes_browser_data", "go:swaps_wallets"} <= {f["rule"] for f in go["findings"]}
    c2 = json.loads((root / "results" / "c2.json").read_text(encoding="utf-8"))
    assert [c["c2"] for c in c2["configs"]] == [["http://192.0.2.87:8087/upload"]]
    iocs = (root / "results" / "iocs.json").read_text(encoding="utf-8")
    assert "192.0.2.87" in iocs
