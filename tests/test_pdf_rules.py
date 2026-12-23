"""What a PDF shows and where its links lead. Every address is invented."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from docutracex.parsers import pdf, pdf_rules, pdf_tools

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


def _findings(tmp_path: Path, data: bytes) -> dict[str, str]:
    p = tmp_path / "a.pdf"
    p.write_bytes(data)
    res = pdf.analyze(p, tmp_path / "x")
    return {f["rule"]: f["severity"] for f in res["findings"] + pdf_tools.analyze(p, res)["findings"]}


def test_the_bait_sample(tmp_path: Path) -> None:
    import samplegen
    got = _findings(tmp_path, samplegen.load().click_lure_pdf())
    assert {r for r, s in got.items() if s == "high"} == {"pdf_page_is_a_link", "pdf_opens_link", "pdf_unc_link", "pdf_program_link", "embedded_program"}
    assert got["pdf_click_lure"] == "medium"


@pytest.mark.parametrize(("url", "want"), [
    ("https://visor.example/factura.exe", ("pdf_program_link", "high")), ("https://visor.example/factura.zip?x=1", ("pdf_archive_link", "medium")),
    ("https://visor.example/plantilla.docm", ("pdf_program_link", "medium")), ("https://198.51.100.7/a", ("pdf_ip_link", "medium")),
    ("https://banco.example@visor.example/a", ("pdf_deceptive_link", "high")), ("\\\\198.51.100.7\\a\\b", ("pdf_unc_link", "high")),
    ("file://visor.example/a", ("pdf_unc_link", "high")), ("search-ms:query=a&crumb=location:x", ("pdf_protocol_link", "high")),
    ("https://factura.pages.dev/a", ("pdf_hosting_link", "low")),
    ("https://www.visor.example", None), ("https://visor.com", None), ("https://visor.com/", None), ("mailto:a@visor.example", None),
    ("https://visor.example/a.pdf", None), ("tel:+34900000000", None), ("file:///C:/a.txt", None)])
def test_links(url: str, want: tuple[str, str] | None) -> None:
    got = pdf_rules.link_kind(url)
    assert (got[:2] if got else None) == want


def test_names_written_with_escapes() -> None:
    assert pdf_rules.hidden_names(b"<</S/J#61vaScript/JS(1)>>")[0] == ["/J#61vaScript = /JavaScript"]
    assert pdf_rules.hidden_names(b"<</BaseFont/TimesNewRoman#2CBold/Name/Fa#C3#A7ade>>") == ([], 0)


def test_letters_inside_a_picture_are_not_a_keyword(tmp_path: Path) -> None:
    body = b"/JS /AA /Launch /OpenAction"
    got = _findings(tmp_path, b"%PDF-1.4\n1 0 obj\n<</Type/Catalog>>\nendobj\n2 0 obj\n<</Length 27>>stream\n" + body
                    + b"\nendstream\nendobj\n3 0 obj\n<</BaseFont/AAAAAB+Calibri>>\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF\n")
    assert not {"js", "launch", "open_action", "additional_actions"} & set(got)


def test_a_keyword_after_a_stream_is_seen(tmp_path: Path) -> None:
    got = _findings(tmp_path, b"%PDF-1.4\n1 0 obj\n<</Length 1>>stream\nx\nendstream\nendobj\n2 0 obj\n<</S/Launch/F(a.exe)>>\nendobj\n"
                    b"3 0 obj\n<</Length 1>>stream\nx\nendstream\nendobj\ntrailer\n<</Root 2 0 R>>\n%%EOF\n")
    assert "launch" in got or "launch_action" in got


def test_the_text_of_a_script_in_hexadecimal(tmp_path: Path) -> None:
    for raw in (b"app.alert('factura')", b"\xfe\xff" + "app.alert('factura')".encode("utf-16-be")):
        p = tmp_path / "h.pdf"
        p.write_bytes(b"%PDF-1.4\n1 0 obj\n<</S/JavaScript/JS<" + raw.hex().encode() + b">>>\nendobj\ntrailer\n<</Root 1 0 R>>\n%%EOF\n")
        assert any("app.alert('factura')" in str(j) for j in pdf.analyze(p, tmp_path / "y")["javascript"])
