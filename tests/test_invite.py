"""Calendar invitations, pages that ask for a device code, and what a PDF carries after its end. Every name and address is invented."""

from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent))
sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
from test_js_techniques import _analyze, _ms, _tree
from test_js_techniques import client  # noqa: F401  (the fixture)

import binkit as bk

from docutracex import invite
from docutracex.parsers import mail_rules, pdf

QR = "https://portal-facturas.example.net/reunion?id=2026-0187"
PE = bk.pe(bits=32, gui=False)


def ics(*body: str, lead: str = "") -> bytes:
    return (lead + "\r\n".join(["BEGIN:VCALENDAR", "VERSION:2.0", "BEGIN:VEVENT", "SUMMARY:Factura 2026-0187", *body, "END:VEVENT", "END:VCALENDAR", ""])).encode()


def item(tmp_path: Path, data: bytes) -> dict:
    p = tmp_path / "a.ics"
    p.write_bytes(data)
    return invite.analyze(p, "a.ics")


def rules(it: dict) -> dict[str, str]:
    return {f["rule"]: f["severity"] for f in it["findings"]}


def _nodes(res: Path) -> list[dict]:
    out, todo = [], list(_tree(res)) if (res / "nested.json").exists() else []
    while todo:
        n = todo.pop(0)
        out.append(n)
        todo += n.get("children") or []
    return out


def _every_rule(res: Path) -> dict[str, str]:
    out: dict[str, str] = {}

    def walk(o: object) -> None:
        if isinstance(o, dict):
            if isinstance(o.get("rule"), str):
                out.setdefault(o["rule"], str(o.get("severity")))
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    for p in res.glob("*.json"):
        walk(json.loads(p.read_text("utf-8")))
    return out


def test_lines_are_put_together() -> None:
    assert invite.lines("DESCRIPTION:uno\r\n  dos\r\n\ttres\r\nX:1") == ["DESCRIPTION:uno dostres", "X:1"]
    assert invite.lines("ATTACH;ENCODING=BASE64:AAAA\nBBBB\nCC==\nEND:VEVENT") == ["ATTACH;ENCODING=BASE64:AAAABBBBCC==", "END:VEVENT"]
    got = invite.read(ics("DESCRIPTION:Ver https://portal.example/a\r\n bc/def\\n y https://portal.example/z\\, gracias"))
    assert got["links"] == ["https://portal.example/abc/def", "https://portal.example/z"]
    assert invite._split('ORGANIZER;CN="a: b":mailto:x@visor.example') == ("ORGANIZER", ';CN="a: b"', "mailto:x@visor.example")


@pytest.mark.parametrize(("body", "want"), [
    (["LOCATION:https://teams.microsoft.com/l/meetup-join/1", "DESCRIPTION:Help https://aka.ms/JoinTeamsMeeting"], {}),
    (["DESCRIPTION:Agenda: https://portal.example/agenda"], {"calendar_link": "low"}),
    (["DESCRIPTION:Sign in to see it: https://portal.example/agenda"], {"calendar_link": "medium"}),
    (["DESCRIPTION:https://portal.example/visor.exe"], {"calendar_link": "high"}),
    (["DESCRIPTION:Open https://microsoft.com/devicelogin and enter the code FCTR2026X"], {"calendar_link": "low", "device_code_phishing": "high"}),
    (["BEGIN:VALARM", "ACTION:PROCEDURE", "ATTACH:C:\\\\Users\\\\Public\\\\visor.exe", "END:VALARM"], {"calendar_alarm_program": "high"}),
    (["BEGIN:VALARM", "ACTION:AUDIO", "ATTACH;FMTTYPE=audio/basic:ftp://portal.example/sonidos/campana.aud", "END:VALARM"], {}),
    (['ATTACH;ENCODING=BASE64;VALUE=BINARY;FILENAME="visor.exe":' + base64.b64encode(PE).decode()], {"calendar_program": "high"})])
def test_what_an_invitation_says(tmp_path, body: list[str], want: dict) -> None:
    assert rules(item(tmp_path, ics(*body))) == want


def test_an_invitation_broken_on_purpose(tmp_path) -> None:
    lead = "".join(f"X-{n}|mesa verde\r\n" for n in range(6))
    data = ics("DESCRIPTION:Hola", lead=lead)
    assert rules(item(tmp_path, data)) == {"calendar_malformed": "medium"} and invite.is_calendar(data)
    assert rules(item(tmp_path, b"BEGIN:VEVENT\r\nSUMMARY:suelto\r\nEND:VEVENT\r\n")) == {}
    for other in (b"From: a@visor.example\r\n\r\nBEGIN:VCALENDAR\r\n", b"<html>\nBEGIN:VCALENDAR", b"text about BEGIN:VCALENDAR"):
        assert not invite.is_calendar(other)


def test_the_invitation_samples(client) -> None:  # noqa: F811
    for name, data in (("invitacion.ics", _ms().invite_qr_ics()), ("reunion", _ms().invite_qr_ics(True)), ("a.eml", _ms().invite_broken_eml())):
        _, res = _analyze(client, name, data)
        got = _every_rule(res)
        assert got["qr_code_url"] == "high", name
        assert QR in {i["value"] for i in json.loads((res / "iocs.json").read_text("utf-8"))["iocs"]}
        assert ("calendar_malformed" in got) == (name != "invitacion.ics")
        assert "_parts" not in (res / ("nested.json" if name == "a.eml" else "shortcut.json")).read_text("utf-8")


def test_a_page_that_asks_for_a_device_code() -> None:
    page = _ms().device_page_html().decode()
    assert rules({"findings": mail_rules.analyze_html(page, "a.html")}).get("device_code_phishing") == "high"
    assert "device_code_phishing" not in rules({"findings": mail_rules.analyze_html(page, "body")})                        # the message has its own check
    manual = "<h1>Azure CLI</h1>" + "<p>How to install the tool in your own server, step by step.</p>" * 60 + "<p>Open https://microsoft.com/devicelogin and enter the code FCTR2026X.</p>"
    link = '<p>More about it</p><a href="https://microsoft.com/devicelogin">devices</a>'
    for text in (manual, link, page.replace("microsoft.com/devicelogin", "portal.example/devicelogin")):
        assert "device_code_phishing" not in rules({"findings": mail_rules.analyze_html(text, "a.html")})
    live = ('<p>Copy your code</p><b id=c></b><script>fetch("/c").then(r=>r.text()).then(t=>{c.textContent=t});navigator.clipboard.writeText(c.textContent);'
            'window.open("https:\\/\\/microsoft.com\\/devicelogin")</script>')
    assert rules({"findings": mail_rules.analyze_html(live, "a.html")})["device_code_phishing"] == "medium"


def test_what_a_pdf_carries_after_its_end(tmp_path) -> None:
    whole = _ms().pdf_marked_script()
    plain = whole[:whole.rfind(b"%%EOF") + 6]
    b64 = base64.b64encode(PE)
    for data, kind in ((whole, "ps1"), (plain + PE, "exe"), (plain + bytes(b ^ 0x5A for b in PE), "exe"), (plain.replace(b"xref\n0 6", b"% FACT" + b64 + b"\nxref\n0 6", 1), "exe"),
                       (plain, ""), (plain + b" " * 900 + b"<!-- portal 2026-07-01 -->" * 30, ""), (plain + plain, "")):
        res: dict = {"embedded": [], "findings": []}
        pdf._hidden_text(data, tmp_path / "x", res)
        assert [e["filename"] for e in res["embedded"]] == ([f"hidden.{kind}"] if kind else []), kind


def test_the_pdf_sample(client) -> None:  # noqa: F811
    _, res = _analyze(client, "factura.pdf", _ms().pdf_marked_script())
    assert any(n["filename"] == "hidden.ps1" for n in _nodes(res)) and _every_rule(res)["pdf_hidden_payload"] == "high"
    assert "https://factura-sync.example.net/estado.txt" in (res / "iocs.json").read_text("utf-8")


def test_hostile_files_end_soon(tmp_path) -> None:
    t = time.monotonic()
    for data in (ics("DESCRIPTION:" + "a\r\n " * 200_000), ics("ATTACH;ENCODING=BASE64:" + "A" * 5_000_000), b"BEGIN:VCALENDAR\r\n" + b"X" * 5_000_000, ics(*["ATTACH;ENCODING=BASE64:AAAA"] * 50_000),
                 ics("DESCRIPTION:" + "https://a" * 200_000), ics("DESCRIPTION:<html>" + "<" * 1_000_000), ics(*["DESCRIPTION:sign in"] * 50_000), b"\n" * 1_000_000 + b"BEGIN:VCALENDAR"):
        item(tmp_path, data)
    mail_rules.analyze_html("https://microsoft.com/devicelogin " + "<script" * 100_000, "a.html")
    pdf._hidden_text(b"%PDF-1.4\n%%EOF" + b"A" * 3_000_000, None, {"embedded": [], "findings": []})
    assert time.monotonic() - t < 60
