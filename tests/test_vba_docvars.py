"""Gaps the real-corpus run found in the own VBA evaluator (ViperMonkey's replacement): document variables
of a Word 97 .doc, Byte() signatures and indexing, the ADODB text stream's BOM, MSScriptControl."""

from __future__ import annotations

import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
import zipcrypto
from cfb import build_cfb

from docutracex.parsers import vba_context
from docutracex.resolve import vba_eval


def _doc_with_variables(dv: dict[str, str]) -> bytes:
    """A minimal Word 97 .doc: a FIB whose fcStwUser / lcbStwUser (FibRgFcLcb97 entry 60) point to
    an extended STTB of names (cbExtra 4) followed by one Xst value per name, in 1Table."""
    sttb = struct.pack("<HHH", 0xFFFF, len(dv), 4)
    for k in dv:
        sttb += struct.pack("<H", len(k)) + k.encode("utf-16-le") + bytes(4)
    for v in dv.values():
        sttb += struct.pack("<H", len(v)) + v.encode("utf-16-le")
    table = bytes(64) + sttb
    fib = bytearray(32)
    struct.pack_into("<HH", fib, 0, 0xA5EC, 0xC1)
    struct.pack_into("<H", fib, 0xA, 0x200)                       # fWhichTblStm: 1Table
    fib += struct.pack("<H", 14) + bytes(28) + struct.pack("<H", 22) + bytes(88)
    rg = bytearray(93 * 8)
    struct.pack_into("<II", rg, 60 * 8, 64, len(sttb))
    fib += struct.pack("<H", 93) + rg
    return build_cfb({"WordDocument": bytes(fib) + bytes(512), "1Table": table})


def test_word97_document_variables(tmp_path: Path) -> None:
    p = tmp_path / "f.doc"
    p.write_bytes(_doc_with_variables({"chunkslen": "2", "chunk0": "QUJD", "chunk1": "REVG"}))
    ctx = vba_context.context(p)
    assert ctx["variables"] == {"chunkslen": "2", "chunk0": "QUJD", "chunk1": "REVG"}


def test_byte_arrays_bom_and_scriptcontrol() -> None:
    code = ('Function X(data() As Byte, key As String) As Byte()\n'
            '    Dim r() As Byte\n    kb = K(key)\n    ReDim r(UBound(data))\n'
            '    For i = 0 To UBound(data)\n        r(i) = data(i) Xor kb(i Mod (UBound(kb) + 1))\n    Next\n'
            '    X = r\nEnd Function\n'
            'Function K(s As String) As Byte()\n    With CreateObject("ADODB.Stream")\n'
            '        .Type = 2\n        .Charset = "utf-8"\n        .Open\n        .WriteText s\n        .Position = 0\n'
            '        .Type = 1\n        .Position = 3\n        K = .Read\n    End With\nEnd Function\n'
            'Sub Document_Open()\n    With CreateObject("MSXML2.DOMDocument").CreateElement("b")\n'
            '        .DataType = "bin.base64"\n        .Text = "KyQBAA=="\n        d = .NodeTypedValue\n    End With\n'
            '    With CreateObject("ADODB.Stream")\n        .Type = 1\n        .Open\n        .Write X(d, "f")\n'
            '        .SaveToFile "C:\\Users\\Public\\a.bin"\n    End With\n'
            '    With CreateObject("MSScriptControl.ScriptControl")\n        .Language = "JScript"\n'
            '        .ExecuteStatement "new ActiveXObject(\'WScript.Shell\').Run(\'a.bin\')"\n    End With\nEnd Sub\n')
    r = vba_eval.resolve(code, {}, "t")
    w = next(s for s in r.stages if s.kind == "write")
    assert bytes(w.data) == bytes(b ^ ord("f") for b in b"+$\x01\x00")        # the key bytes after the BOM
    ex = next(s for s in r.stages if s.kind == "exec")
    assert ex.sink == "ScriptControl.ExecuteStatement (JScript)" and "WScript.Shell" in ex.data


def test_docvar_chunk_sample(tmp_path: Path) -> None:
    from oletools.olevba import VBA_Parser
    p = tmp_path / "f.docm"
    p.write_bytes(zipcrypto.read(ROOT / "samples" / "samples.zip", "word/sample_docvar_chunks.docm"))
    code = "\n".join(c for _, _, _, c in VBA_Parser(str(p)).extract_macros())
    r = vba_eval.resolve(code, vba_context.context(p), "VBA")
    w = next(s for s in r.stages if s.kind == "write")
    assert bytes(w.data)[:2] == b"MZ" and b"factura 2026-0187" in bytes(w.data)
    assert w.target.endswith("factura_2026-0187.exe")
    assert any(s.kind == "exec" and "factura_2026-0187.exe" in s.data for s in r.stages)
