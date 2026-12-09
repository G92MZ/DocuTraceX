"""DocuTraceX's own Excel 4.0 (XLM) reader and evaluator (XLMMacroDeobfuscator replacement, step 1)."""

from __future__ import annotations

import io
import random
import sys
import zipfile
from pathlib import Path

import pytest

from docutracex.parsers import xlm, xlm_eval, xlm_read

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import zipcrypto

X = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def _sample(name: str) -> bytes:
    return zipcrypto.read(ROOT / "samples" / "samples.zip", name)


def _xlsm(cells: dict[str, str], names: dict[str, str] | None = None, sheet: dict[str, str] | None = None) -> bytes:
    """A minimal macro workbook: ``cells`` on macro sheet Macro1, ``sheet`` on worksheet Hoja1."""
    def sheet_xml(root: str, data: dict[str, str]) -> str:
        rows: dict[int, list[str]] = {}
        for ref, v in data.items():
            row = int("".join(ch for ch in ref if ch.isdigit()))
            esc = v.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            cell = (f'<c r="{ref}"><f>{esc[1:]}</f></c>' if v.startswith("=")
                    else f'<c r="{ref}" t="inlineStr"><is><t>{esc}</t></is></c>')
            rows.setdefault(row, []).append(cell)
        body = "".join(f'<row r="{r}">{"".join(c)}</row>' for r, c in sorted(rows.items()))
        return f'<{root} xmlns="{X}"><sheetData>{body}</sheetData></{root}>'

    dn = "".join(f'<definedName name="{k}">{v}</definedName>' for k, v in (names or {}).items())
    wb = (f'<workbook xmlns="{X}" xmlns:r="{R}"><sheets><sheet name="Hoja1" sheetId="1" r:id="rId1"/>'
          f'<sheet name="Macro1" sheetId="2" state="veryHidden" r:id="rId2"/></sheets>'
          f'<definedNames>{dn}</definedNames></workbook>')
    rels = (f'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{R}/worksheet" Target="worksheets/sheet1.xml"/>'
            f'<Relationship Id="rId2" Type="http://schemas.microsoft.com/office/2006/relationships/xlMacrosheet" '
            f'Target="macrosheets/sheet1.xml"/></Relationships>')
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.xml", wb)
        z.writestr("xl/_rels/workbook.xml.rels", rels)
        z.writestr("xl/worksheets/sheet1.xml", sheet_xml("worksheet", sheet or {}))
        z.writestr("xl/macrosheets/sheet1.xml", sheet_xml("xm:macrosheet", cells).replace(
            "<xm:macrosheet ", '<xm:macrosheet xmlns:xm="http://schemas.microsoft.com/office/excel/2006/main" '))
    return buf.getvalue()


def _run(cells: dict[str, str], **kw) -> dict:
    res = xlm_eval.analyze(_xlsm(cells, {"_xlnm.Auto_Open": "Macro1!$A$1"}, **kw))
    assert res is not None
    return res


@pytest.mark.parametrize("name", ["excel/sample_xlm_staged.xlsm", "excel/sample_xlm_staged.xls"])
def test_staged_sample_resolves_download_and_launch(name: str) -> None:
    res = xlm_eval.analyze(_sample(name))
    assert res["format"] == name.rsplit(".", 1)[1]
    assert res["entry_points"] == ["Auto_Open → Macro1!A1"]
    # the FOR loop decodes "rundll32.exe " (each character shifted by one)
    assert res["exec"] == ["rundll32.exe C:\\Users\\Public\\fac.dll,DllRegisterServer"]
    call = res["calls"][0]
    assert (call["dll"], call["function"]) == ("urlmon", "URLDownloadToFileA")
    assert res["urls"] == ["http://cdn-update.example.net/files/factura_2026-0187.bin"]
    assert any(p.startswith("GET.WORKSPACE(13)") for p in res["probes"])
    assert len(res["written"]) == 3 and res["stopped"].startswith("HALT at Macro1!C3")
    assert {f["rule"] for f in res["findings"]} >= {"xlm_resolved_launch", "xlm_resolved_download",
                                                     "xlm_anti_analysis", "xlm_self_modifying"}


def test_existing_samples_and_xlsb_test_file() -> None:
    res = xlm_eval.analyze(_sample("excel/sample.xlsm"))
    assert res["exec"] == ["rundll32.exe C:\\Users\\Public\\upd.dll,DllRegisterServer"]
    res = xlm_eval.analyze((ROOT / "tests" / "data" / "excel4_sample_macro.xlsb").read_bytes())
    assert res["format"] == "xlsb"
    assert res["alerts"] == ["This is a sample Excel 4 macro"]
    # encrypted with Excel's default password
    res = xlm_eval.analyze(_sample("excel/sample_velvet.xlsm"))
    assert res["urls"] == ["http://cdn-update.example.net/files/upd.bin"]
    assert any("VelvetSweatshop" in n for n in res["notes"])


def test_text_parser_round_trip_and_r1c1() -> None:
    node = xlm_read.parse_text('=IF(A1<>"x",CONCATENATE(CHAR(65),Hoja1!$B$2),-R[1]C[2]%)', 5, 3)
    assert xlm_read.render(node) == 'IF(A1<>"x",CONCATENATE(CHAR(65),Hoja1!$B$2),-E6%)'
    assert xlm_read.parse_text("R2C3")[1:4] == (None, 2, 3)
    assert xlm_read.parse_text("'Mi hoja'!A1:B3")[0] == "area"


def test_block_if_while_register_and_files() -> None:
    res = _run({
        "A1": '=SET.NAME("n",0)',
        "A2": "=WHILE(n<3)",
        "A3": "=SET.NAME(\"n\",n+1)",
        "A4": "=NEXT()",
        "A5": "=IF(n=3)",
        "A6": '=REGISTER("Kernel32","WinExec","JCJ","Lanza",,1,9)',
        "A7": '=Lanza("cmd /c echo "&n,0)',
        "A8": "=ELSE()",
        "A9": '=EXEC("never")',
        "A10": "=END.IF()",
        "A11": '=FOPEN("C:\\Users\\Public\\f.vbs",3)',
        "A12": '=FWRITELN(A11,"WScript.Echo "&Hoja1!A1)',
        "A13": "=FCLOSE(A11)",
        "A14": '=FORMULA("=R[1]C+1",R16C1)',
        "A15": "=RETURN()",
    }, sheet={"A1": "hola"})
    assert res["exec"] == []
    funcs = [(c["function"], c["via"]) for c in res["calls"]]
    assert ("WinExec", "REGISTER as Lanza") in funcs and ("WinExec", "registered alias Lanza") in funcs
    assert res["calls"][1]["args"] == ["cmd /c echo 3", "0"]
    assert res["files"][0]["path"] == "C:\\Users\\Public\\f.vbs"
    assert res["files"][0]["data"] == "WScript.Echo hola\r\n"
    assert res["written"][0].startswith("Macro1!A16 ← =R[1]C+1")
    assert res["stopped"] == "end of macro"
    assert {f["rule"] for f in res["findings"]} >= {"xlm_resolved_launch", "xlm_file_write"}


def test_goto_run_evaluate_and_unknowns() -> None:
    res = _run({
        "A1": "=RUN(B1)",
        "A2": '=EXEC(EVALUATE("""po""&""wershell"""))',
        "A3": "=GOTO(C1)",
        "A4": '=EXEC("skipped")',
        "B1": '=SET.NAME("x",MID("abcdef",2,3))',
        "B2": "=RETURN()",
        "C1": '=EXEC(x&FUNCION.RARA())',
        "C2": "=HALT()",
    })
    assert res["exec"] == ["powershell"]
    assert res["unsupported"] == {"FUNCION.RARA": 1}
    assert any(line.startswith("Macro1!B1:") for line in res["trace"])


def test_loops_are_bounded() -> None:
    res = _run({"A1": "=GOTO(A1)"})
    assert res["stopped"].startswith("step limit")


def test_adapter_runs_own_engine_and_compares(tmp_path: Path) -> None:
    p = tmp_path / "f.xlsm"
    p.write_bytes(_sample("excel/sample_xlm_staged.xlsm"))
    res = xlm.analyze(p)
    assert res["available"] and res["xlm_macros"]
    assert res["own"]["exec"]
    assert res["formulas"][0].startswith("Macro1!A1: =IF(")
    rules = [f["rule"] for f in res["findings"]]
    assert rules.count("xlm_macros") == 1 and "xlm_resolved_download" in rules
    if res.get("tool_available"):
        # XLMMacroDeobfuscator 0.2.7 stops early on this workbook (at SET.NAME), so
        # what the own engine resolves may be shared or own-only, never tool-only.
        cmp = res["compare"]
        url = "http://cdn-update.example.net/files/factura_2026-0187.bin"
        cmd = "rundll32.exe C:\\Users\\Public\\fac.dll,DllRegisterServer"
        assert url in cmp["urls"]["both"] + cmp["urls"]["only_docutracex"]
        assert cmd in cmp["exec"]["both"] + cmp["exec"]["only_docutracex"]
        assert not cmp["urls"]["only_xlmdeobfuscator"]
        assert not cmp["exec"]["only_xlmdeobfuscator"]


def test_fuzzed_workbooks_never_raise() -> None:
    """A broken container may fail to open (the adapter reports it); once read, the
    evaluator never raises, whatever the cells and tokens hold."""
    rnd = random.Random(187)
    seeds = [_sample("excel/sample_xlm_staged.xls"), _sample("excel/sample_xlm_staged.xlsm"),
             (ROOT / "tests" / "data" / "excel4_sample_macro.xlsb").read_bytes()]
    evaluated = 0
    for data in seeds:
        for _ in range(80):
            buf = bytearray(data)
            for _ in range(rnd.randint(1, 12)):
                buf[rnd.randrange(len(buf))] = rnd.randrange(256)
            try:
                book = xlm_read.read(bytes(buf))
            except Exception:  # noqa: BLE001,S112  (a broken container: the adapter reports it)
                continue
            if book is not None:
                xlm_eval.evaluate(book)
                evaluated += 1
    assert evaluated > 50
