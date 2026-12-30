"""Decryption routines run alone on an emulated CPU (docutracex/emulation): what they give and what stops them."""

from __future__ import annotations

import sys
from pathlib import Path

import pefile
import pytest

from docutracex import appsettings, isolation
from docutracex.emulation import decrypt, find

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
needs = pytest.mark.skipif(not decrypt.available(), reason="Unicorn not installed")
BASE = 0x400000


@pytest.fixture()
def setting():  # noqa: ANN201
    old = appsettings.emulate_decryption()
    yield appsettings.set_emulate_decryption
    appsettings.set_emulate_decryption(old)


def _run(code: str, *, x64: bool = False, until: int = 0, seconds: int = 6) -> dict:
    image = bytes.fromhex(code).ljust(0x2000, b"\xcc")
    (got,) = decrypt.emulate(image, BASE, x64, [{"start": 0, "until": until}], seconds)
    return got


@needs
def test_the_sample_gives_its_text_and_its_program(tmp_path: Path) -> None:
    pytest.importorskip("capstone")
    import make_samples as ms
    blob = ms.emulated_exe()
    rec = decrypt.recover(pefile.PE(data=blob, fast_load=True), blob, tmp_path / "out")
    assert [f["kind"] for f in rec["files"]] == ["program", "text"] and rec["runs"] == 2
    assert (tmp_path / "out" / "decrypted-program-1.exe").read_bytes().rstrip(b"\0") == ms.packman_exe().rstrip(b"\0")
    assert b"http://cdn-update.example.net/factura-2026-0201.bin" in (tmp_path / "out" / "decrypted-strings.txt").read_bytes()
    assert rec["findings"][0]["rule"] == "pe_decrypted_by_emulation" and rec["findings"][0]["severity"] == "medium"


@needs
def test_what_stops_it() -> None:
    assert _run("ebfe", seconds=2)["stop"] == "limit"                          # a loop without end
    assert _run("cd2e")["stop"] == "interrupt"                                 # int 2Eh
    for x64, code in ((False, "0f34"), (True, "0f05")):                        # sysenter, syscall
        assert _run(code + "90" * 8, x64=x64, until=8)["stop"] != "end"
    assert _run("64a130000000" + "90" * 4, until=8)["stop"].startswith("outside")      # the PEB
    assert _run("ff1500104000", until=6)["stop"].startswith("outside")         # an API: its slot holds no address
    assert _run("a100000050" + "90" * 4, until=7)["stop"].startswith("outside")        # memory that is not the program's
    # mov byte ptr [401000h], 0C3h · jmp 401000h: what it wrote is not run
    got = _run("c60500104000c3" + "e9f40f0000")
    assert got["stop"] == "decrypted" and got["at"] == 0x1000


@needs
def test_64_bits_and_the_stack() -> None:
    # lea rdi, [rbp-40h] · mov rax, … · xor rax, … · mov [rdi], rax: a string built in a local
    key = 0x1122334455667788
    text = int.from_bytes(b"cmd.exe\0", "little") ^ key
    code = "488d7dc0" + "48b8" + text.to_bytes(8, "little").hex() + "48b9" + key.to_bytes(8, "little").hex() + "4831c8" + "488907"
    got = _run(code, x64=True, until=len(bytes.fromhex(code)))
    assert got["stop"] == "end" and got["stack"] == [b"cmd.exe\0"]


def test_only_what_was_decrypted_counts() -> None:
    assert decrypt.judge(b"A" * 64, b"A" * 64, b"") is None                    # nothing changed
    assert decrypt.judge(b"kernel32.dll\0", bytes(13), b"..kernel32.dll\0") is None      # copied from the program
    assert decrypt.judge(b"203.0.113.47:8080", bytes(17), b"") == ("text", b"203.0.113.47:8080")
    assert decrypt.judge(b"236 at 00406E98", bytes(15), b"") is None           # a number written as text


def test_a_routine_is_found_by_its_loop() -> None:
    pytest.importorskip("capstone")
    import make_samples as ms
    pe = pefile.PE(data=ms.emulated_exe(), fast_load=True)
    image = pe.get_memory_mapped_image()
    calls = find.calls(image, [(0x1000, 0x200)], BASE, False)
    assert [c["routine"] for c in calls] == [0x1100, 0x1100] and calls[0]["until"] <= calls[1]["start"]
    copy = bytes.fromhex("6800204000e8060000005dc3cccccc" + "8a06880746474975f8c3").ljust(64, b"\xcc")   # (a copy is not one)
    assert find.calls(copy, [(0, len(copy))], BASE, False) == []


def test_off_by_default_and_only_in_the_container(setting, monkeypatch) -> None:  # noqa: ANN001
    assert appsettings.DEFAULTS["analysis"]["emulate_decryption"] is False
    setting(False)
    assert decrypt.allowed() == "turned off in Settings"
    setting(True)
    monkeypatch.setattr(decrypt, "available", lambda: True)
    monkeypatch.setattr(isolation, "supported", lambda: True)
    monkeypatch.setattr(isolation, "inside", lambda: False)
    assert "only runs inside the isolated container" in decrypt.allowed()
    monkeypatch.setattr(isolation, "inside", lambda: True)
    assert decrypt.allowed() == ""
    with pytest.raises(ValueError):
        appsettings.set_emulate_decryption("yes")  # type: ignore[arg-type]


@needs
def test_in_a_case(setting, tmp_path: Path) -> None:  # noqa: ANN001
    pytest.importorskip("capstone")
    import make_samples as ms

    from docutracex.parsers import pe as pe_parser
    if isolation.supported():
        pytest.skip("on Windows it needs the container")
    src = tmp_path / "factura.exe"
    src.write_bytes(ms.emulated_exe())
    for on in (False, True):
        setting(on)
        item = pe_parser.analyze(src, "factura.exe", run_tools=True, unpack_dir=tmp_path / f"u{on}")
        assert bool(item.get("emulation")) is on
        assert ("decrypted-program-1.exe" in [c["filename"] for c in item.get("_children") or []]) is on
        assert ("pe_decrypted_by_emulation" in [x["rule"] for x in item["findings"]]) is on
