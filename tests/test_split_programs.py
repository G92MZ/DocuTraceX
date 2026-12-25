"""Programs that an installer puts together from pieces, AutoIt loaders that carry one sealed, and self-extracting files that
7-Zip does not open as they are."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms  # noqa: E402

from docutracex import nested  # noqa: E402
from docutracex.parsers import au3eval, autoit, batch, unpack  # noqa: E402
from docutracex.resolve import argv, au3_sealed, bat_eval  # noqa: E402
from docutracex.resolve import transforms as T  # noqa: E402


def _batch(tmp_path: Path, code: str, files: dict[str, bytes] | None = None):  # noqa: ANN202
    for n, d in (files or {}).items():
        (tmp_path / n).write_bytes(d)
    tok = argv.FOLDER.set(tmp_path)
    try:
        s = bat_eval.resolve(code)
    finally:
        argv.FOLDER.reset(tok)
    return {x.target.rsplit("\\", 1)[-1]: x.data for x in s.stages if x.kind == "write"}, s


# --- batch: the pieces -------------------------------------------------------------------
def test_pieces_beside_the_script_are_joined(tmp_path) -> None:
    got, _ = _batch(tmp_path, 'set /p ="MZ" > out\\x.pif <nul\r\nfindstr /V "Mark" one.txt >> out\\x.pif\r\ncopy /b /y out\\x.pif + two.txt out\\x.pif\r\n'
                              "cd out\r\ncopy /b ..\\a.xlsm + ..\\b.xlsm t\r\nx.pif t\r\n",
                    {"one.txt": b"Mark: not its own\n\x90\x00\x03" + b"A" * 40, "two.txt": b"\x00B" * 20, "a.xlsm": b"\x01\x02" * 20, "b.xlsm": b"\x03" * 20})
    assert got["x.pif"] == b"MZ\x90\x00\x03" + b"A" * 40 + b"\x00B" * 20
    assert got["t"] == b"\x01\x02" * 20 + b"\x03" * 20


def test_a_piece_that_is_not_there_joins_nothing(tmp_path) -> None:
    got, s = _batch(tmp_path, "copy /b a.bin + missing.bin x.exe\r\nx.exe\r\n", {"a.bin": b"MZ" + bytes(60)})
    assert "x.exe" not in got and any("missing.bin" in e for e in s.errors)


def test_files_outside_the_folder_are_never_read(tmp_path) -> None:
    inner = tmp_path / "in"
    inner.mkdir()
    (tmp_path / "secret.txt").write_bytes(b"x" * 50)
    got, _ = _batch(inner, "copy /b ..\\secret.txt + ..\\secret.txt out.txt\r\n")
    assert got == {}
    link = inner / "link.txt"
    try:
        link.symlink_to(tmp_path / "secret.txt")
    except OSError:                                   # Windows without the right to make one
        return
    assert _batch(inner, "copy /b link.txt + link.txt out.txt\r\n")[0] == {}


def test_filler_opens_no_block_and_runs_nothing(tmp_path) -> None:
    filler = "".join(f"abWeekend(Cup(Assists{'(Victoria' * (i % 3)}(\r\n" for i in range(30))
    got, s = _batch(tmp_path, filler + "Set gap= \r\nSet a=ech\r\n" + filler + "%a%o%gap%WScript.Quit : factura 0187 > f.vbs\r\n" + filler)
    assert b"WScript.Quit : factura 0187" in got["f.vbs"]
    assert not [x for x in s.steps if "Weekend" in x["value"]]
    # a real block goes on, with several lines
    got, _ = _batch(tmp_path, "if 1==1 (\r\n  echo first line of the file > g.txt\r\n  echo second line >> g.txt\r\n)\r\n")
    assert b"second line" in got["g.txt"]


def test_the_whole_chain_of_the_sample(tmp_path) -> None:
    with zipfile.ZipFile(io.BytesIO(ms.split_program_zip())) as z:
        z.extractall(tmp_path)
    p = tmp_path / "Enterprises.xlsm"
    assert nested._kind(p, p.name) == "other" and nested._kind(tmp_path / "Violation.xlsm", "Violation.xlsm") == "other"
    langs, text = nested._content_languages(p, {"kind": "other"})
    assert langs[0] == "batch"
    tok = argv.FOLDER.set(tmp_path)
    try:
        r = batch.analyze(p, tmp_path / "none", {}, fallback=True, fallback_text=text)
    finally:
        argv.FOLDER.reset(tok)
    assert "bat_joins_pieces" in {f["rule"] for f in r["findings"]}
    import base64
    files = {s["target"].rsplit("\\", 1)[-1]: base64.b64decode(s["data_b64"]) for s in r["scripts"][0]["decoded_stages"]}
    assert files["Island.pif"][:2] == b"MZ" and b"AutoIt v3 Script" in files["Island.pif"]
    assert autoit.start(files["t"]) == 559


@pytest.mark.parametrize("name, data, kind", [
    ("a.xlsm", b"\x07\x91" * 600, "other"), ("a.docx", b"PK\x03\x04" + bytes(60), "ooxml"), ("a.doc", b"\xd0\xcf\x11\xe0" + bytes(600), "ole"),
    ("a.xls", b"\x09\x08\x10\x00" + bytes(60), "ole"), ("a.xls", b"<html><table>", "ole"), ("a.doc", b"MIME-Version: 1.0\r\n", "ole"),
])
def test_an_office_name_needs_something_that_office_opens(tmp_path, name, data, kind) -> None:
    p = tmp_path / name
    p.write_bytes(data)
    assert nested._kind(p, name) == kind


# --- AutoIt ------------------------------------------------------------------------------
def test_compiled_scripts_with_bytes_before_their_mark(tmp_path) -> None:
    blob = ms.autoit_a3x()
    assert autoit.start(blob) == 0 and autoit.start(b"\x07" * 559 + blob) == 559
    assert autoit.start(b"MZ" + bytes(500) + blob) == -1 and autoit.start(ms.split_program_zip()) == -1
    p = tmp_path / "t"
    p.write_bytes(b"\x07" * 559 + blob)
    r = autoit.analyze(p, tmp_path / "out")
    assert r["recovered"] and "after 559 bytes" in r["findings"][0]["detail"]


def test_strings_behind_call_and_loops_are_read() -> None:
    d = au3eval.deobfuscate(ms.sealed_program_au3().decode())
    assert {"kernel32.dll", "VirtualAlloc", "CallWindowProc", ms.SEALED_KEY} <= {x["value"] for x in d["decoded"]}


def test_a_sealed_program_is_opened_with_a_string_of_the_script() -> None:
    code = au3eval.deobfuscate(ms.sealed_program_au3().decode())["code"]
    (data, recipe), = au3_sealed.open_all(code)
    assert data[:2] == b"MZ" and b"DocuTraceX inert sample" in data and ms.SEALED_KEY in " ".join(recipe) and "LZNT1" in recipe
    # without the key there is nothing, and hexadecimal text that is not a program is not one
    assert au3_sealed.open_all(code.replace(ms.SEALED_KEY, "another string")) == []
    assert au3_sealed.open_all('$A = "' + "4D5A" + "00" * 5000 + '"\r\n') == []


def test_lznt1_of_the_generator_is_the_one_windows_reads() -> None:
    for data in (b"MZ" + bytes(9000), b"abcabcabc" * 700, bytes(range(256)) * 20, b""):
        assert T.lznt1(ms._lznt1(data)) == data


# --- self-extracting files ---------------------------------------------------------------
def test_the_archive_of_a_self_extracting_file_is_cut_out(tmp_path) -> None:
    blob = ms.sfx_rewritten_exe()
    p = tmp_path / "a.exe"
    p.write_bytes(blob)
    inner, ext = unpack._inner_archive(p)
    assert ext == ".7z" and blob.endswith(inner + bytes(range(1, 256)) * 3)
    assert unpack.sfx_commands(blob, 0) == ["RunProgram=%%T\\factura.exe"]
    assert unpack.sfx_commands(b"MZ" + bytes(100), 0) == []
