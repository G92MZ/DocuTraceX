"""Gaps the real-corpus run found in the Office / RTF analysis: Equation Editor objects in RTFs rtfobj cannot
read (the own objdata decoder reads them as Word does), and in OOXML embeddings renamed from .bin."""

from __future__ import annotations

import io
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import zipcrypto
from cfb import build_cfb

from docutracex.parsers import office_rules, rtf


def test_obfuscated_rtf_equation_object(tmp_path: Path) -> None:
    p = tmp_path / "f.rtf"
    p.write_bytes(zipcrypto.read(ROOT / "samples" / "samples.zip", "word/sample_rtf_obfuscated_equation.rtf"))
    r = rtf.analyze(p, ".rtf", tmp_path / "x" / "extracted")
    own = [o for o in r["objects"] if o.get("decoder") == "DocuTraceX objdata decoder"]
    assert own and own[0]["class_name"] == "EQuaTION.3" and own[0].get("stored_path")
    assert "equation_editor" in {f["rule"] for f in r["findings"]}
    assert r["object_groups"][0]["class"] == "EQuaTION.3"


def test_ole1_header_with_random_version() -> None:
    import struct
    data = b"\x6b\x2e\x91\x04" + struct.pack("<II", 2, 11) + b"eQUATIOn.3\x00" + struct.pack("<III", 0, 0, 4) + b"MTEF"
    o = rtf._ole1(data)
    assert o["ole1_class"] == "eQUATIOn.3" and o["_native"] == b"MTEF"
    assert "ole1_class" not in rtf._ole1(b"\x00" * 64)


def test_renamed_ooxml_embedding(tmp_path: Path) -> None:
    eq = build_cfb({"\x01oLE10nATive": b"\x5a\x11\x77\x3c" + bytes(200)},
                   root_clsid=bytes.fromhex("02ce020000000000c000000000000046"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("[Content_Types].xml", "<Types/>")
        z.writestr("xl/workbook.xml", "<workbook/>")
        z.writestr("xl/embeddings/Kq7.zRt", eq)
    p = tmp_path / "f.xlsx"
    p.write_bytes(buf.getvalue())
    rules = {(f["rule"], f["location"]) for f in office_rules.analyze_ooxml(p)["findings"]}
    assert ("equation_editor", "xl/embeddings/Kq7.zRt") in rules
    assert not any(r == "package_object" for r, _ in rules)          # garbage is not a Package header
