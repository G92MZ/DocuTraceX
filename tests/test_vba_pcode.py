"""Own reader of the VBA p-code (docutracex/parsers/vba_pcode.py)."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

import pytest

from docutracex.parsers import oletools_suite, vba_pcode, vba_tools, vbscript

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import ovba
import zipcrypto


def _doc(tmp_path: Path, source: str, *lines: tuple, code: ovba.Compiled | None = None) -> Path:
    """A vbaProject.bin with that source and those compiled lines: (indentation, instructions…)."""
    c = code or ovba.Compiled()
    for indent, *ops in lines:
        c.line(indent, *ops)
    p = tmp_path / "vbaProject.bin"
    p.write_bytes(ovba.vba_project_bin([ovba.Module("Modulo1", source, pcode=c)]))
    return p


def _back(tmp_path: Path, *ops: tuple, indent: int = 0) -> str:
    m = vba_pcode.read(_doc(tmp_path, "", (indent, *ops)))["modules"][0]
    return m["code"]


@pytest.mark.parametrize("ops, text", [
    ([("LitStr", "a"), ("LitStr", 'b"c'), ("Concat",), ("St", "x")], 'x = "a" & "b""c"'),
    ([("LitDI2", 5), ("Ld", "i"), ("Ld", "obj"), ("ArgsMemSt", "Item", 1)], "obj.Item(i) = 5"),
    ([("SetStmt",), ("New", 0), ("Set", "x")], None),                                      # no table of types: as instructions
    ([("LitDI2", 0xFFFF), ("St", "x")], "x = -1"), ([("LitHI2", 0xFFFF), ("St", "x")], "x = &HFFFF"),
    ([("LitDI4", 1, 0), ("St", "x")], "x = 1&"), ([("LitDI4", 0x86A0, 1), ("St", "x")], "x = 100000"),
    ([("LitR8", *struct.unpack("<4H", struct.pack("<d", 0.1))), ("St", "x")], "x = 0.1"),
    ([("LitR8", *struct.unpack("<4H", struct.pack("<d", 3.0))), ("St", "x")], "x = 3#"),
    ([("LitR8", *struct.unpack("<4H", struct.pack("<d", 1.58088703224912E-4))), ("St", "x")], "x = 1.58088703224912E-04"),
    ([("LitDate", *struct.unpack("<4H", struct.pack("<d", 25569.5))), ("St", "x")], "x = #1/1/1970 12:00:00 PM#"),
    ([("Ld", "x"), ("LitDI2", 1), ("Eq",), ("If",), ("BoSImplicit",), ("ExitSub",), ("EndIf",)], "If x = 1 Then Exit Sub"),
    ([("Ld", "x"), ("If",), ("BoSImplicit",), ("LitDI2", 1), ("St", "a"), ("Else",), ("BoSImplicit",), ("LitDI2", 2), ("St", "a"),
      ("EndIf",)], "If x Then a = 1 Else a = 2"),
    ([("StartForVariable",), ("Ld", "i"), ("EndForVariable",), ("LitDI2", 10), ("LitDI2", 1), ("LitDI2", 1), ("UMi",), ("ForStep",)],
     "For i = 10 To 1 Step -1"),
    ([("StartForVariable",), ("Ld", "c"), ("EndForVariable",), ("Ld", "cs"), ("ForEach",)], "For Each c In cs"),
    ([("LitDI2", 1), ("Case",), ("LitDI2", 3), ("LitDI2", 5), ("CaseTo",), ("LitDI2", 9), ("CaseGt",), ("CaseDone",)],
     "Case 1, 3 To 5, Is > 9"),
    ([("LitDI2", 1), ("Sharp",), ("PrintChan",), ("Ld", "a"), ("PrintItemSemi",), ("Ld", "b"), ("PrintItemNL",)], "Print #1, a; b"),
    ([("LitDI2", 1), ("Sharp",), ("Ld", "s"), ("LineInput",)], "Line Input #1, s"),
    ([("Ld", "f"), ("LitDI2", 1), ("Sharp",), ("LitDefault",), ("Open", 0x120)], "Open f For Binary Access Read As #1"),
    ([("OnError", 1, 0)], "On Error Resume Next"), ([("OnError", 2, 0)], "On Error GoTo 0"), ([("OnError", 0, "Fin")], "On Error GoTo Fin"),
    ([("Ld", "a"), ("ParamByVal",), ("Ld", "b"), ("ParamNamed", "Modo"), ("ArgsCall", 0, "Hacer", 2)], "Call Hacer(ByVal a, Modo:=b)"),
    ([("LitStr", "TEMP"), ("ArgsLd", 8, "Environ", 1), ("St", "x")], 'x = Environ$("TEMP")'),
    ([("Ld", "x"), ("ParamOmitted",), ("Ld", "y"), ("ArgsCall", 16, "f", 3)], "f x, , y"),
    ([("LitDI2", 1), ("St", "a"), ("BoS", 0), ("LitDI2", 2), ("St", "b"), ("QuoteRem", 20, " dos")], "a = 1: b = 2        ' dos"),
    ([("LineCont", struct.pack("<2H", 4, 8)), ("Ld", "a"), ("Ld", "b"), ("Concat",), ("St", "x")], "x = a & _\n        b"),
    ([("Reparse", "  esto no compila (")], "  esto no compila ("),
    ([("Option", 4)], "Option Explicit"),
])
def test_lines_written_back(tmp_path: Path, ops: list[tuple], text: str | None) -> None:
    got = _back(tmp_path, *ops)
    assert got == text if text is not None else "[p-code not written back" in got and "SetStmt; New" in got


def test_declarations(tmp_path: Path) -> None:
    c = ovba.Compiled()
    lines = [(0, ("FuncDefn", 6, c.proc("Suma", [("a", 2, 4), ("b", 2, 1)], function=3))),
             (4, ("Dim",), ("VarDefn", 1, c.var("s")), ("VarDefn", 1, c.var("v", 12, shown=False))),
             (4, ("Dim", 1), ("LitDI2", 7), ("VarDefn", 2, c.const("K", 2))), (0, ("EndFunc",))]
    m = vba_pcode.read(_doc(tmp_path, "", *lines, code=c))["modules"][0]
    assert m["code"].splitlines() == ["Public Function Suma(ByVal a As Integer, b As Integer) As Long", "    Dim s As String, v",
                                      "    Const K As Integer = 7", "End Function"]
    assert m["unread"] == 0 and m["listing"].startswith("Line #0:\n\tFuncDefn/6 ")


def test_same_code_as_the_source_is_silent(tmp_path: Path) -> None:
    """Spaces, capitals, attributes and where a line is broken are not a difference."""
    p = _doc(tmp_path, "Option   explicit\r\nX = 1 _\r\n  + 2\r\n", (0, ("Option", 4)),
             (0, ("LitDI2", 1), ("LitDI2", 2), ("Add",), ("St", "x")))
    r = vba_pcode.read(p)
    m = r["modules"][0]
    assert not m["only_pcode"] and not m["only_source"] and not vba_pcode.differs(m) and r["version"].startswith("VBA 7")
    assert oletools_suite.from_pcode(p) == []
    res = vba_tools.analyze(p, "ole", True, [{"code": "X = 1"}])
    assert not [f for f in res["findings"] if f["rule"] in ("vba_stomping", "vba_source_removed")]


def test_project_without_pcode_and_damaged(tmp_path: Path) -> None:
    p = tmp_path / "a.bin"
    p.write_bytes(ovba.vba_project_bin([ovba.Module("M", "Sub A()\r\nEnd Sub\r\n")]))
    r = vba_pcode.read(p)
    assert not r["modules"] and "no p-code" in r["errors"][0]
    c = ovba.Compiled()
    c.line(0, ("LitDI2", 1), ("St", "x"))
    good = c.stream()
    project = vba_pcode._Project(c.project(c.names), False, "cp1252")
    assert project.names == ["x"]
    # the header of the module touched: its tables are lost, its lines are still found
    bad = bytearray(good)
    bad[0x19:0x1D] = b"\xff\xff\xff\x7f"
    m = vba_pcode._Module(project, bytes(bad))
    assert m.partial and vba_pcode._Line(m, m.lines()[0]).text() == "x = 1"
    for cut in range(0, len(good), 7):
        try:
            vba_pcode._Module(project, good[:cut]).lines()
        except vba_pcode.PcodeError:
            pass
    for cut in range(0, 160, 5):
        p = vba_pcode._Project(c.project(c.names)[:max(cut, 4)], False, "cp1252")       # cut: it says so, and names nothing
        assert p.names == ["x"] or p.error
    assert vba_pcode.read(ROOT / "README.md")["modules"] == []


def test_older_versions_number_the_instructions_differently() -> None:
    ops5 = [o for o in vba_pcode._OPS if o[0] not in vba_pcode._LACKS[5]]
    ops7 = [o for o in vba_pcode._OPS if o[0] not in vba_pcode._LACKS[7]]
    assert len(vba_pcode._OPS) == 264 and len(ops7) == 261 and len(ops5) == 253
    assert ops7[182][0] == "LitStr" and vba_pcode._OPS[185][0] == "LitStr" and ops5[174][0] == "LitStr"


def test_stomped_sample(tmp_path: Path) -> None:
    p = tmp_path / "sample_vba_stomped.docm"
    p.write_bytes(zipcrypto.read(ROOT / "samples" / "samples.zip", "word/sample_vba_stomped.docm"))
    ole = oletools_suite.analyze(p, tmp_path / "o")
    mods = ole["tools"]["olevba"]["modules"]
    assert [bool(m.get("from_pcode")) for m in mods] == [False, True] and "Gracias" in mods[0]["code"]
    res = vba_tools.analyze(p, "ooxml", True, mods)
    f = next(x for x in res["findings"] if x["rule"] == "vba_stomping")
    assert f["severity"] == "high" and "CreateObject" in f["evidence"]
    m = res["pcode"]["modules"][0]
    assert m["only_pcode_count"] >= 12 and m["only_source"] == ['    MsgBox "Gracias por su pago de la factura 2026-0187", vbInformation']
    # what runs is the compiled code: the address written back to front and the launch
    out = vbscript.analyze(p, tmp_path / "x", {"oletools": ole})
    sc = next(s for s in out["scripts"] if s["kind"] == "vba")
    text = str(sc["resolution"])
    assert "https://facturas-pago.example.net/visor.bin" in text and "wscript.exe" in text and "Gracias" not in sc["code"]
    from docutracex.dynamic import runs
    proj = runs.vba_project(p.read_bytes(), p.name)
    assert "StrReverse" in proj["code"] and "Gracias" not in proj["code"]


def test_source_removed(tmp_path: Path) -> None:
    p = _doc(tmp_path, "", *[(0, ("LitDI2", n), ("St", "x")) for n in range(4)])
    res = vba_tools.analyze(p, "ole", True, oletools_suite.analyze(p, tmp_path / "o")["tools"]["olevba"]["modules"])
    assert "vba_source_removed" in {f["rule"] for f in res["findings"]}
