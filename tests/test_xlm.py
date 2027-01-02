"""The Excel 4.0 (XLM) macro step: its result for files without macros, and for files that are not a workbook."""

from __future__ import annotations

import zipfile
from pathlib import Path

from docutracex.parsers import xlm

CT_BASE = (
    '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="xml" ContentType="application/xml"/></Types>'
)


def test_xlm_result_shape_on_non_xlm(tmp_path: Path) -> None:
    """A workbook without XLM macros yields a well-formed, finding-free result."""
    wb = (
        '<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<sheets><sheet name="Visible" sheetId="1"/></sheets></workbook>'
    )
    # rev: gmzpt
    pkg = tmp_path / "m.xlsx"
    with zipfile.ZipFile(pkg, "w") as z:
        z.writestr("[Content_Types].xml", CT_BASE)
        z.writestr("xl/workbook.xml", wb)

    res = xlm.analyze(pkg)
    assert res["module"] == "xlmdeobf"
    assert res["available"] and res["xlm_macros"] is False
    assert res["findings"] == [] and res["code_text"] == ""


def test_xlm_handles_missing_file_gracefully(tmp_path: Path) -> None:
    """A path that is not a workbook never raises; errors are captured."""
    res = xlm.analyze(tmp_path / "does-not-exist.xlsx")
    assert res["module"] == "xlmdeobf"
    assert res["findings"] == []
    # Either unavailable or an error string, but never an exception.
    assert res["xlm_macros"] is False


def test_an_excel_95_macro_sheet_is_reported_even_if_its_formulas_are_not_read(monkeypatch, tmp_path) -> None:
    import struct
    from docutracex.parsers import xlm_read

    def rec(rt: int, body: bytes) -> bytes:
        return struct.pack("<HH", rt, len(body)) + body

    def sheet(name: bytes, kind: int, state: int) -> bytes:
        return rec(0x0085, struct.pack("<IBBB", 0, state, kind, len(name)) + name)

    for kind, found in ((1, True), (0, False)):
        book = rec(0x0809, struct.pack("<HHHH", 0x0500, 5, 0, 1995)) + sheet(b"Facturas", 0, 0) + sheet(b"Calculo", kind, 2) + rec(0x0A, b"")
        monkeypatch.setattr(xlm_read, "_workbook_stream", lambda data, b=book: b)
        f = tmp_path / "factura.xls"
        f.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\0" * 600)
        res = xlm.analyze(f)
        assert res["xlm_macros"] is found
        assert any("Excel 5/95" in x["detail"] for x in res["findings"]) is found


def test_the_retired_tool_is_not_loaded_even_if_it_is_still_installed() -> None:
    import subprocess
    from docutracex import quiet
    out = subprocess.run(quiet.python_tool_cmd("oletools.olevba", ["--help"]), capture_output=True, text=True, timeout=120)
    assert "pywin32" not in out.stdout + out.stderr and "sage" in out.stdout


def test_oleid_does_not_say_no_about_macros_it_cannot_read(tmp_path: Path) -> None:
    from docutracex.parsers import oletools_suite
    f = tmp_path / "factura.xlsx"
    with zipfile.ZipFile(f, "w") as z:
        z.writestr("[Content_Types].xml", CT_BASE)
        z.writestr("xl/workbook.xml", '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"/>')
    res: dict = {"tools": {}, "findings": []}
    oletools_suite._run_oleid(f, res)
    rows = [r for r in res["tools"]["oleid"].get("indicators", []) if r["id"] == "xlm"]
    assert all(r["value"] == "not checked here" for r in rows)
