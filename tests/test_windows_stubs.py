"""Files that every installer brings and that are not what they look like: Windows' API set tables, word lists."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms  # noqa: E402

from docutracex.parsers import lief_info, pe  # noqa: E402
from docutracex.resolve import langdetect  # noqa: E402


@pytest.mark.parametrize(("entry", "severity"), [("0x0", "low"), ("0x1a40", "high")])
def test_forwards_without_code_are_not_a_proxy(entry: str, severity: str) -> None:
    exports = [{"name": f"f{i}", "forward": f"ucrtbase.f{i}"} for i in range(30)]
    f = lief_info._pe_findings({"format": "PE", "exports": exports, "entrypoint": entry}, "file:a.dll")
    assert [x["severity"] for x in f if x["rule"] == "lief_forwarded_exports"] == [severity]


@pytest.mark.parametrize("entry", [0, 0x1000])
def test_an_api_set_file_is_not_a_renamed_program(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, entry: int) -> None:
    b = bytearray(_ms().lief_helper_dll())
    e = int.from_bytes(b[0x3C:0x40], "little")
    b[e + 40:e + 44] = entry.to_bytes(4, "little")
    p = tmp_path / "api-ms-win-crt-heap-l1-1-0.dll"
    p.write_bytes(bytes(b))
    monkeypatch.setattr(pe, "_version_string", lambda _pe, k: "apisetstub" if k == "OriginalFilename" else "")
    said = [f["detail"] for f in pe.analyze(p, p.name)["findings"] if f["rule"] == "pe_masquerade" and "OriginalFilename" in f["detail"]]
    assert bool(said) is bool(entry)


def test_the_signer_is_named_and_not_the_first_certificate() -> None:
    sig = {"signers": [{"subject": "CN=Facturas Ejemplo"}], "certificates": [{"subject": "CN=Example Root CA"}]}
    f = lief_info._pe_findings({"format": "PE", "signatures": [sig], "signature_check": "OK"}, "file:a.exe")
    assert "Facturas Ejemplo" in next(x for x in f if x["rule"] == "lief_signature_valid")["detail"]


def test_a_word_list_is_not_a_script() -> None:
    words = ["import", "from", "def", "dim", "function", "sub", "set", "then", "wend", "echo"] + [f"palabra{'abcdefghij'[i % 10]}" for i in range(400)]
    assert langdetect.word_list("\n".join(words)) and langdetect.languages("\n".join(words)) == []
    script = "Dim x\nSet x = CreateObject(\"WScript.Shell\")\nx.Run \"notepad.exe\"\n" + "\n".join(words)
    assert not langdetect.word_list(script)
