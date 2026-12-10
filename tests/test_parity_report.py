"""Parity report (scripts/parity_report.py): each original tool against its own replacement."""

from __future__ import annotations

import json
from pathlib import Path

import parity_report as pr


def _case(tmp_path: Path, modules: dict, extra: dict | None = None, name: str = "factura.xlsm") -> pr.Case:
    root = tmp_path / "case"
    (root / "results").mkdir(parents=True)
    (root / "original").mkdir()
    (root / "original" / name).write_bytes(b"inert")
    (root / "case.json").write_text(json.dumps({"original": {"filename": name}}), encoding="utf-8")
    for k, v in modules.items():
        (root / "results" / f"{k}.json").write_text(json.dumps(v), encoding="utf-8")
    for rel, v in (extra or {}).items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(v), encoding="utf-8")
    return pr.load_case(root)


def test_stored_comparisons_any_module_and_unknown_tools(tmp_path: Path) -> None:
    url = "http://cdn-update.example.net/files/factura_2026-0187.bin"
    case = _case(tmp_path, {
        "xlmdeobf": {"compare": {"urls": {"both": [url], "only_docutracex": [], "only_xlmdeobfuscator": []},
                                 "exec": {"both": [], "only_docutracex": ["rundll32.exe C:\\Users\\Public\\fac.dll"],
                                          "only_xlmdeobfuscator": ["cmd /c whoami"]}}},
        "python": {"script": {"pycdc_compare": {"calls_both": 7, "only_pycdc": [], "only_docutracex": ["exec("]}}},
        # a future module storing its comparison the same way is picked up as is
        "java": {"compare": {"only_cfr": ["Runtime.exec("], "only_docutracex": [], "both": []}},
    })
    assert case.name == "factura.xlsm"
    cmps = pr.stored_comparisons(case)
    by = {(c.pair, c.category): c for c in cmps}
    assert by[("xlmdeobfuscator", "URLs")].both == [url]
    assert by[("xlmdeobfuscator", "commands run")].only_original == ["cmd /c whoami"]
    assert by[("pycdc", "calls")].n_both() == 7
    assert by[("cfr", "java")].only_original == ["Runtime.exec("]
    rep = pr.build_report({"factura.xlsm": cmps}, {}, "test")
    verdicts = {t["id"]: t["verdict"] for t in rep["tools"]}
    assert verdicts["xlmdeobfuscator"].startswith("keep")          # something only the original saw
    assert verdicts["pycdc"] == "ready to retire"
    assert verdicts["vipermonkey"] == "no data"
    assert verdicts["pcodedmp"] == "no own code yet"
    assert verdicts["nuitka-extractor"] == "no data"
    md = pr.to_markdown(rep)
    assert "| XLMMacroDeobfuscator |" in md and "`cmd /c whoami`" in md


def test_own_only_never_blocks_and_one_original_only_anywhere_does() -> None:
    ok = pr.Cmp("peepdf", "CVEs", ["CVE-2010-0188"], [], ["CVE-2013-2729"])
    bad = pr.Cmp("peepdf", "CVEs", [], ["CVE-2009-0927"], [])
    pair = pr._BY_ID["peepdf"]
    assert pr.verdict(pair, [ok]) == "ready to retire"
    assert pr.verdict(pair, [ok, bad]).startswith("keep")
    assert pr.verdict(pair, []) == "no data"


def test_special_shapes(tmp_path: Path) -> None:
    case = _case(tmp_path, {
        "golang": {"objects": [{"result": {"contrast": {"rows": [
            {"field": "Go version", "docutracex": "go1.22.5", "goresym": "1.22.5", "agree": True},
            {"field": "main module", "docutracex": "", "goresym": "example.com/invoicesync", "agree": None}]}}}]},
        "nested": {"items": [{"unpack": {"inno_compare": {"tool": "innounp", "AppName": {
            "docutracex": "Visor Facturas", "innounp": "Visor Facturas", "same": True},
            "compiled_code": "only_docutracex"}}}]},
    }, extra={"dotnet_decompiled/abc.json": {"rename_compare": {"obfuscated_left_de4dot": 0,
                                                                "obfuscated_left_docutracex": 3}}})
    go = pr.goresym_comparisons(case)[0]
    assert go.both == ["Go version: 1.22.5"] and go.only_original == ["main module: example.com/invoicesync"]
    inno = pr.inno_comparisons(case)[0]
    assert inno.pair == "innounp" and inno.only_own == ["compiled [Code]"] and not inno.only_original
    d4 = pr.de4dot_comparisons(case)[0]
    assert d4.only_original and "3 more" in d4.only_original[0]


def test_didier_listings() -> None:
    text = ("  1:       216 '\\x05SummaryInformation'\n  5: M     668 'Macros/VBA/NewMacros'\n"
            "A: word/vbaProject.bin\n A1:       445 'PROJECT'\n A3: m     977 'VBA/ThisDocument'\n")
    streams, macros = pr.parse_oledump(text)
    assert "|\\x05SummaryInformation" in streams and "word/vbaProject.bin|PROJECT" in streams
    assert macros == {"|Macros/VBA/NewMacros", "word/vbaProject.bin|VBA/ThisDocument"}
    eml = "1: M         multipart/mixed\n2:       343 text/plain\n3:       116 application/octet-stream (Factura_2026-0187.pdf.exe)\n"
    assert pr.parse_emldump(eml) == ["multipart/mixed", "text/plain",
                                     "application/octet-stream (Factura_2026-0187.pdf.exe)"]
    assert pr.multiset(["text/html", "text/html"]) == ["text/html", "text/html #2"]
    assert pr._formula_item("Macro1!R2C1: =HALT()") == "Macro1!A2: =HALT()"
    assert pr._formula_item("Macro1!AB12: =HALT()") == "Macro1!AB12: =HALT()"


def test_end_to_end_on_inert_samples(tmp_path: Path, monkeypatch) -> None:
    out = tmp_path / "out"
    rep = pr.run(None, None, out, ["excel/sample_xlm_staged.xlsm", "excel/sample.xlsb", "email/sample.eml"], [])
    assert (out / "parity.json").is_file() and (out / "parity.md").is_file()
    assert rep["samples"] == 3 and not rep["errors"]
    tools = {t["id"]: t for t in rep["tools"]}
    # the own XLSB reader reads every macro formula pyxlsb2 reads
    assert tools["pyxlsb2"]["samples_compared"] == 1 and tools["pyxlsb2"]["only_original"] == 0
    for tid in ("xlmdeobfuscator", "zipdump", "emldump"):
        assert tools[tid]["only_original"] == 0, tools[tid]
    # --cases: cases the app already analysed are read back, nothing re-run
    from docutracex.config import settings
    cases_dir = tmp_path / "cases"
    cases_dir.mkdir()
    monkeypatch.setattr(settings, "cases_dir", cases_dir)
    sample = pr.ROOT / "samples" / "excel" / "sample.xlsb"
    pr.analyse("sample.xlsb", sample.read_bytes(), cases_dir)
    rep2 = pr.run(None, cases_dir, tmp_path / "out2", [], ["pyxlsb2"])
    assert [t["id"] for t in rep2["tools"]] == ["pyxlsb2"]
    assert rep2["tools"][0]["samples_compared"] == 1 and rep2["tools"][0]["verdict"] == "ready to retire"


def test_normalisations_that_are_not_detection_gaps() -> None:
    # pdf-parser's --search is a substring match: /EmbeddedFiles is not an /EmbeddedFile object
    out = ("obj 1 0\n Type: /Catalog\n<< /Names << /EmbeddedFiles << /Names [(f.exe) 11 0 R] >> >> >>\n\n"
           "obj 10 0\n Type: /EmbeddedFile\n<< /Type /EmbeddedFile /Length 40 >>\n")
    assert pr.pdf_parser_objects(out, "/EmbeddedFile") == ["10"]
    # the watermark note the own view adds is not data
    view = {"hosts": ["CDN-Update.example.net"],
            "summary": {"Watermark": "0 — trial / no licence — shared by every trial or cracked build"}}
    assert pr._cobalt_items(view) == {"host cdn-update.example.net", "Watermark: 0"}


def test_peepdf_js_guess_needs_a_js_name(tmp_path: Path) -> None:
    """peepdf's "JavaScript code" guess (stream text that looks like code) only counts when the PDF has a
    /JS or /JavaScript name: a font or a licence text is not a detection gap."""
    def pdf(js_count: int) -> dict:
        return {"module": "pdftools", "structure": {"counts": {"keywords": {"/JS": {"count": js_count}}}},
                "peepdf": {"versions": [{"js_objects": [12], "triggers": {}, "actions": {}, "elements": []}]}}
    for n, expect in ((0, False), (1, True)):
        case = _case(tmp_path / str(n), {"pdftools": pdf(n)}, name="licence.pdf")
        js = [c for c in pr.pdf_comparisons(case) if c.pair == "peepdf" and c.category.startswith("triggers")]
        assert ("JavaScript code" in (js[0].only_original + js[0].both)) is expect


def test_own_pdf_triggers_like_peepdf() -> None:
    """The own parser lists the objects carrying /OpenAction, /AA, /Names, /AcroForm, as peepdf does."""
    import zipfile

    import zipcrypto

    from docutracex.parsers import pdf_objects
    z = Path(__file__).resolve().parents[1] / "samples" / "samples.zip"
    assert "pdf/sample.pdf" in zipfile.ZipFile(z).namelist()
    trig = pdf_objects.analyze(zipcrypto.read(z, "pdf/sample.pdf"))["counts"]["triggers"]
    assert trig == {"/OpenAction": [1], "/Names": [1], "/AcroForm": [1]}
    trig = pdf_objects.analyze(zipcrypto.read(z, "pdf/sample_pdf_objstm_hidden.pdf"))["counts"]["triggers"]
    assert trig["/AA"] == [3] and trig["/OpenAction"] == [1]
