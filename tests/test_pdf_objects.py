"""Own PDF object parser (pdfid / peepdf / pdf-parser replacement)."""

from __future__ import annotations

import sys
import zlib
from pathlib import Path

from docutracex.parsers import pdf_objects as po
from docutracex.parsers import pdf_tools


def _ms():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import make_samples
    return make_samples


def test_objstm_hidden_sample() -> None:
    r = po.analyze(_ms().pdf_objstm_doc())
    assert r["hidden_in_objstm"] == [5, 7]
    js = r["javascript"][0]
    assert js["object"] == 5 and js["in_object_stream"] == 8 and "util.printf" in js["code"]
    assert r["cve_ids"] == ["CVE-2008-2992"]
    assert r["launch"] == [{"object": "7", "program": "cmd.exe", "parameters": "/c start factura.exe"}]
    assert r["embedded"][0]["filename"] == "factura.exe" and r["embedded"][0]["magic"] == "4d5a9000"
    assert r["uris"] == ["http://cdn-update.example.net/portal/factura-2026-0187"]
    assert [v["type"] for v in r["versions"]] == ["original", "update"]
    assert r["versions"][1]["actions"] == {"/URI": [12]}
    k = r["counts"]["keywords"]
    assert k["/JavaScript"] == {"count": 1, "obfuscated": 1} and k["/Launch"]["count"] == 1
    assert r["counts"]["obfuscated_names"] == ["/J#61vaScript"]
    assert r["counts"]["after_last_eof"] > 0 and r["counts"]["eof_markers"] == 2
    assert {"/OpenAction", "/Launch", "/JS"} <= set(r["dumps"])


def test_pdf_tools_findings_and_comparison(tmp_path: Path) -> None:
    f = tmp_path / "f.pdf"
    f.write_bytes(_ms().pdf_objstm_doc())
    res: dict = {"findings": [], "tools": {}}
    pdf_tools._structure(f.read_bytes(), res)
    rules = {x["rule"] for x in res["findings"]}
    assert {"pdf_known_cve", "data_after_eof", "active_content_in_object_stream"} <= rules
    pdf_tools._compare_pdfid(" /JS                    0\n /Launch                0\n /Page                  2\n", res)
    diff = res["compare"]["pdfid"]["differences"]
    assert diff == {"/JS": {"pdfid": 0, "docutracex": 1}, "/Launch": {"pdfid": 0, "docutracex": 1}}


def test_filters_and_predictor() -> None:
    raw = b"hello pdf filters " * 20
    # PNG Up predictor rows, then Flate, then ASCIIHex
    cols = 10
    rows = [raw[i:i + cols].ljust(cols, b"\0") for i in range(0, len(raw), cols)]
    enc, prev = bytearray(), bytes(cols)
    for r in rows:
        enc += b"\x02" + bytes((a - b) & 0xFF for a, b in zip(r, prev))
        prev = r
    data = zlib.compress(bytes(enc)).hex().encode() + b">"
    out, filters, err = po.decode_stream(data, {"Filter": [po.Name("AHx"), po.Name("Fl")],
                                                "DecodeParms": [None, {"Predictor": 12, "Columns": cols}]})
    assert not err and filters == ["ASCIIHexDecode", "FlateDecode"] and out.startswith(raw)
    import base64
    out, _, err = po.decode_stream(b"<~" + base64.a85encode(b"Hello World") + b"~>",
                                   {"Filter": po.Name("ASCII85Decode")})
    assert out == b"Hello World" and not err


def test_broken_file_still_parsed() -> None:
    data = (b"%PDF-1.4\n1 0 obj <</Type/Catalog/OpenAction 2 0 R>> endobj\n"
            b"2 0 obj <</S/JavaScript/JS (app.alert\\(1\\)) 2 0 obj garbage\n"
            b"3 0 obj <</Length 999/Filter/FlateDecode>> stream\nnot zlib\nendstream endobj")
    r = po.analyze(data)
    assert r["javascript"][0]["code"] == "app.alert(1)"
    assert r["stream_errors"]
