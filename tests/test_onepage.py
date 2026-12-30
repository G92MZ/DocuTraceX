"""The case on one page (docutracex/onepage.py). Every address and name is invented."""

from __future__ import annotations

import importlib.util
import sys
import threading
import time
from pathlib import Path

import pytest

from docutracex import onepage, story
from docutracex.storage import CasePaths, write_json

sys.path.insert(0, str(Path(__file__).parent))
from test_findings_groups_ui import _free_port  # noqa: E402
from test_js_techniques import _analyze  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    return TestClient(create_app())


def test_addresses_are_defanged_and_file_names_are_not(client, tmp_path: Path) -> None:
    paths = CasePaths("20260101-000000-aaaaaaaa")
    paths.subresult("iocs").parent.mkdir(parents=True)
    write_json(paths.subresult("iocs"), {"iocs": [{"type": "domain", "value": "visor.example"}, {"type": "email", "value": "a@visor.example"}, {"type": "domain", "value": "nota.py"},
                                                  {"type": "ipv4", "value": "203.0.113.9"}]})
    safe = onepage._defanger(paths, {"nota.py"})
    assert safe("a@visor.example, visor.example, www.visor.example.pdf, 203.0.113.9 and nota.py") == "a[@]visor[.]example, visor[.]example, www.visor.example.pdf, 203[.]0[.]113[.]9 and nota.py"
    assert safe("(https://otro.example/x.exe)") == "(hxxps://otro[.]example/x.exe)"


def test_what_the_case_says_cannot_break_the_page() -> None:
    d = {"title": "<img src=x>|`.eml", "level": "none", "label": "No signs", "why": "a_b*c*", "facts": [("Subject", "[x](https://visor.example) <b>")],
         "steps": [{"text": f"{story.q('a`<script>')} runs", "deduced": False, "source": "", "also": []}], "missing": [], "more": 0, "marked": [], "marked_more": 0, "foot": "x",
         "indicators": [{"type": "url", "value": "https://visor.example/a|b", "what": story.q("<i>.js")}]}
    md, page = onepage.markdown(d), onepage.page(d)
    assert r"\[x\](https://visor.example) \<b\>" in md and "`a'<script>` runs" in md and r"a\|b" in md
    assert not any(x in page for x in ("<img", "<script", "<b>\n", "<i>")) and "&lt;script&gt;" in page


def test_the_sample_message(client) -> None:
    cid, _ = _analyze(client, "sample.eml", (SAMPLES / "email" / "sample.eml").read_bytes())
    got = client.get(f"/api/cases/{cid}/onepage/copy").json()
    md = got["markdown"]
    for part in ("## Malicious: `sample.eml`", "### What happened", "**Deduced:**", "### What could not be seen", "| `hxxp://cdn-update[.]example[.]net/files/upd.bin` | Downloaded and run by `report.docm` |"):
        assert part in md, md
    assert "http://" not in md and "block" not in md.lower() and "Look at it in Hex" not in md
    assert len(md.splitlines()) < 60 and "<h3>What happened</h3>" in got["html"]                    # (one page)
    assert "http://cdn-update.example.net" in client.get(f"/api/cases/{cid}/onepage/copy?defang=false").json()["markdown"]
    # what the analyst confirms goes in, what they discard goes out
    findings = client.get(f"/api/cases/{cid}/components").json()["findings"]
    eq = next(f["id"] for f in findings if f["rule"] == "equation_editor")
    client.put(f"/api/cases/{cid}/marks/{eq}", json={"state": "true_positive", "comment": "seen before"})
    for value, state in (("http://cdn-update.example.net/files/upd.bin", "false_positive"), ("http://203.0.113.47/doc/factura.rtf", "true_positive")):
        r = client.post(f"/api/cases/{cid}/manual-findings", json={"kind": "ioc", "value": value, "state": state, "location": "url", "rule": "ioc", "detail": f"url: {value}"})
        assert r.status_code == 200, r.text
    md = client.get(f"/api/cases/{cid}/onepage/copy").json()["markdown"]
    table = md.split("### Indicators named here")[1].split("###")[0]
    assert "seen before" in md.split("### Confirmed by the analyst")[1]
    assert "upd.bin" not in table and "| `hxxp://203[.]0[.]113[.]47/doc/factura.rtf` | Confirmed by the analyst |" in table


def test_a_program_and_a_clean_file_have_their_page_too(client) -> None:
    for name in ("windows-pe/sample_injector.exe", "pdf/sample_pdf_invoice_clean.pdf"):
        path = SAMPLES / name
        if not path.is_file():
            path = next((SAMPLES / name.split("/")[0]).iterdir())
        cid, _ = _analyze(client, path.name, path.read_bytes())
        r = client.get(f"/api/cases/{cid}/onepage")
        assert r.status_code == 200 and path.name in r.text and "SHA-256" in r.text
    assert client.get("/api/cases/20200101-000000-aaaaaaaa/onepage").status_code == 404


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None, reason="playwright not installed")
def test_copied_from_the_page(client, tmp_path: Path) -> None:
    import uvicorn
    from pypdf import PdfReader
    cid, _ = _analyze(client, "sample.eml", (SAMPLES / "email" / "sample.eml").read_bytes())
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(client.app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except Exception as exc:  # noqa: BLE001
                pytest.skip(f"chromium not available: {exc}")
            page = browser.new_context(permissions=["clipboard-read", "clipboard-write"]).new_page()
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{port}/")
            page.evaluate("(id) => openComponents(id, 'findings')", cid)
            page.click("[data-one-page]")
            page.frame_locator("#reports-pane-one iframe").locator("h3").first.wait_for()
            page.click('[data-one="html"]')
            page.get_by_text("Copied: paste it").wait_for()
            kinds = page.evaluate("async () => (await navigator.clipboard.read())[0].types")
            assert set(kinds) == {"text/html", "text/plain"}
            assert "hxxp" in page.evaluate("navigator.clipboard.readText()")
            page.uncheck(".one-defang")
            assert not page.inner_text(".one-status")
            page.click('[data-one="markdown"]')
            page.get_by_text("Copied: paste it").wait_for()
            assert "http://cdn-update.example.net" in page.evaluate("navigator.clipboard.readText()")
            page.goto(f"http://127.0.0.1:{port}/api/cases/{cid}/onepage")
            pdf = tmp_path / "page.pdf"
            page.pdf(path=str(pdf), prefer_css_page_size=True)
            assert len(PdfReader(str(pdf)).pages) == 1                      # the fullest sample, printed
            assert not errors
            browser.close()
    finally:
        server.should_exit = True
