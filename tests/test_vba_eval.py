"""VBA macros resolved statically on the VBScript evaluator (in place of ViperMonkey): the VBA-only syntax, the
Office object model from the document, and the entry points Office calls."""
from __future__ import annotations

import base64
import zipfile
from pathlib import Path

from docutracex.parsers import oletools_suite, vba_context, vbscript
from docutracex.resolve import vba_eval

ROOT = Path(__file__).resolve().parent.parent


def _doc(tmp_path: Path, name: str) -> Path:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        p = tmp_path / Path(name).name
        p.write_bytes(z.read(name, pwd=b"infected"))
    return p


def test_preprocess_vba_only_syntax() -> None:
    code, decl = vba_eval.preprocess(
        'Attribute VB_Name = "M"\nOption Explicit\n#If VBA7 Then\nPrivate Declare PtrSafe Function Dl Lib "urlmon" '
        'Alias "URLDownloadToFileA" _\n  (ByVal a As LongPtr) As Long\n#Else\nPrivate Declare Function Dl Lib "x" ()\n'
        '#End If\nSub S()\nDim a As String, b As New Collection\nOpen "C:\\x.txt" For Output As #2\n'
        'Print #2, "hola"\nClose #2\nDebug.Print a\nx = Chr$(65) & Mid$("ab", 1, 1)\nDl 0\nEnd Sub\n')
    assert [d["alias"] for d in decl][:1] == ["URLDownloadToFileA"]
    assert "Declare" not in code and "Attribute" not in code and "#If" not in code and " As " not in code
    assert 'vba_open "C:\\x.txt", "output", 2' in code and 'vba_print 2, "hola"' in code and "vba_close 2" in code
    assert "Chr(65) & Mid(" in code and "URLDownloadToFileA 0" in code and "Debug" not in code
    assert code.count("\n") >= 14                                   # lines stay where they were


def test_office_model_reads_the_document_and_says_what_it_lacks() -> None:
    s = vba_eval.resolve('Sub Workbook_Open()\nShell Sheets("Datos").Range("B2").Value & " " & '
                         'UserForm1.TextBox1.Text & " " & ActiveDocument.Variables("v").Value\nEnd Sub\n',
                         {"cells": {("Datos", "B2"): "cmd /c echo"}, "controls": {"UserForm1": {"TextBox1": "hola"}}})
    assert s.stats["entry_points"] == ["Workbook_Open"]
    assert s.unresolved and "the document variable 'v'" in s.unresolved[0]["depends_on"]
    s = vba_eval.resolve('Sub AutoOpen()\nShell Cells(2, 2).Value & " /c " & UserForm1.TextBox1.Text\nEnd Sub\n',
                         {"cells": {("Sheet1", "B2"): "cmd"}, "controls": {"UserForm1": {"TextBox1": "echo"}}})
    assert [st["value"] for st in s.steps if st["what"] == "Shell launches"] == ["'cmd /c echo'"]


def test_sample_features(tmp_path: Path) -> None:
    p = _doc(tmp_path, "word/sample_vba_features.docm")
    res = vbscript.analyze(p, tmp_path / "x", {"oletools": oletools_suite.analyze(p, tmp_path / "o")})
    sc = next(s for s in res["scripts"] if s["kind"] == "vba")
    rules = {f["rule"] for f in res["findings"]}
    assert {"vba_resolved_stages", "vba_resolved_download"} <= rules
    assert any(d["url"] == "https://factura-sync.example.net/pago.php" for d in sc["resolution"]["downloads"])
    st = next(s for s in sc["decoded_stages"] if s.get("written_to", "").endswith("factura.vbs"))
    data = base64.b64decode(st["data_b64"]) if st.get("data_b64") else st["text"].encode()
    assert b"inert DocuTraceX sample" in data
    assert any("wscript.exe" in str(x.get("value")) for x in sc["resolution"]["steps"])


def test_document_variables_and_properties(tmp_path: Path) -> None:
    ctx = vba_context.context(_doc(tmp_path, "word/sample.docm"))
    assert ctx["variables"]["cfg"] and ctx["properties"]["Referencia"] == "FAC-2026-0187"
    ctx = vba_context.context(_doc(tmp_path, "excel/sample.xlsm"))
    assert ctx["sheets"] and ctx["cells"]


def test_side_by_side_with_vipermonkey(tmp_path: Path) -> None:
    p = _doc(tmp_path, "word/sample_vba_features.docm")
    vm = {"actions": [{"action": "Download", "parameters": "['https://factura-sync.example.net/pago.php']"},
                      {"action": "Download", "parameters": "['http://only-vm.example/x']"}]}
    res = vbscript.analyze(p, tmp_path / "x", {"oletools": oletools_suite.analyze(p, tmp_path / "o"),
                                               "vipermonkey": vm})
    c = next(s for s in res["scripts"] if s["kind"] == "vba")["vipermonkey"]
    assert c["both"] == ["https://factura-sync.example.net/pago.php"] and c["only_vipermonkey"] == ["http://only-vm.example/x"]
