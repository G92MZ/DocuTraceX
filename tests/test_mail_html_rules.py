"""Mail and web pages: what tells bait from an ordinary message or page. Every host is invented."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from docutracex import domainsim, htmlpage, similarity
from docutracex.parsers import mail, mail_rules

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


def _page(html: str, location: str = "page") -> dict[str, str]:
    st = htmlpage.structure(html)
    fs = mail_rules.analyze_html(html, location) + htmlpage.rules(html, st, htmlpage._victims(html, st), location, [])
    return {f["rule"]: f["severity"] for f in fs}


LOGIN = '<form method="post" action="{}"><input name="user"><input type="password" name="pass"></form>'


def test_a_sign_in_form_depends_on_where_it_is() -> None:
    assert _page(LOGIN.format("/login"))["html_credential_form"] == "medium"
    assert _page(LOGIN.format("/login"), "attachment:factura.html")["html_credential_form"] == "high"
    assert _page(LOGIN.format("https://facturas.example/p.php"))["html_credential_form"] == "high"


@pytest.mark.parametrize(("html", "rule", "severity"), [
    ("<p>Press Windows + R, then press Ctrl+V and Enter to verify you are human</p>", "html_clickfix", "high"),
    ("<p>Abra el terminal. Pegue el código y pulse Intro</p>", "html_clickfix", "high"),
    ("<div>https://accounts.google.com/signin</div>" + LOGIN.format("/a"), "html_fake_address_bar", "high"),
    ('<img src="https://logo.clearbit.com/acme.example">' + LOGIN.format("/a"), "html_logo_by_domain", "high"),
    ('<input style="-webkit-text-security: disc" name="p">', "html_disguised_password", "high"),
    ('<form action="https://buscador.example/q"><input name="q"></form>', "html_search_form", "low"),
    ('<a href="data:text/html;base64,QUJD">ver</a>', "data_uri_payload", "high"),
])
def test_new_and_corrected_rules(html: str, rule: str, severity: str) -> None:
    assert _page(html).get(rule) == severity


def test_an_ordinary_page_has_nothing_serious() -> None:
    got = _page('<style>@font-face{src:url(data:font/woff2;base64,AAAA)}</style><iframe marginwidth="0" marginheight="0" width="468" height="60" '
                'src="https://anuncios.example/a"></iframe><script>fetch("/api/poema/" + select.value).then(ver); location.hash = "a";</script>'
                "<select><option>uno</option></select><p>Press Ctrl+V to paste the text in the editor. Copy it with Ctrl+C.</p>")
    assert not {r for r, s in got.items() if s in ("high", "medium")} - {"html_js_redirect"}


@pytest.mark.parametrize(("name", "label", "inside"), [
    ("apple", "pineapple", False), ("apple", "applecore", False), ("apple", "apple-id", True), ("apple", "appleid2", True),
    ("paypal", "securepaypal", True), ("outlook", "outlook365", True), ("microsoft", "xmicrosoftx", True), ("amazon", "amazonas", False)])
def test_a_brand_inside_a_name(name: str, label: str, inside: bool) -> None:
    assert similarity.name_inside(name, label) is inside


def test_a_brand_only_in_front_of_the_domain() -> None:
    assert [x[:2] for x in mail_rules.check_domain("outlook.proveedor.example")] == [("brand_in_subdomain", "medium")]
    assert domainsim._embedded("applecore.visor.example", "visor.example", "apple", similarity.thresholds()) is None


def _mail(headers: str, body: str = "Hola", tmp_path: Path | None = None) -> dict[str, str]:
    p = tmp_path / "a.eml"
    p.write_bytes((headers + "MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n" + body).encode())
    m = mail.analyze(p, ".eml", None)
    r = mail_rules.analyze(p, ".eml", m, None)
    return {f["rule"]: f["severity"] for f in m["findings"] + r["findings"]}


BASE = "From: Ana <ana@acme.example>\r\nTo: b@acme.example\r\nSubject: Hola\r\nMessage-ID: <1@acme.example>\r\nDate: Mon, 15 Jun 2026 09:12:00 +0200\r\n"


def test_a_date_with_no_zone_does_not_stop_the_analysis(tmp_path: Path) -> None:
    got = _mail(BASE + "Received: from a.example by b.example; Mon, 15 Jun 2026 07:12:05\r\nReceived: from c.example by a.example; "
                "Mon, 15 Jun 2026 09:12:02 +0200\r\n", tmp_path=tmp_path)
    assert "parse_error" not in got and "received_time_reversed" not in got


@pytest.mark.parametrize(("second", "rule"), [("09:05:00 +0200", "received_clock_skew"), ("06:47:00 +0200", "received_time_reversed")])
def test_a_clock_that_is_wrong_is_not_a_forgery(tmp_path: Path, second: str, rule: str) -> None:
    got = _mail(BASE + f"Received: from a.example by b.example; Mon, 15 Jun 2026 {second}\r\nReceived: from c.example by a.example; "
                "Mon, 15 Jun 2026 09:12:02 +0200\r\n", tmp_path=tmp_path)
    assert rule in got


def test_access_to_the_account(tmp_path: Path) -> None:
    got = _mail(BASE, "Entre en https://microsoft.com/devicelogin con el código FCT2X0187", tmp_path)
    assert got["device_code_phishing"] == "high"
    link = ("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=00000000-0000-0000-0000-000000000187&scope=Mail.Read%20offline_access"
            "&redirect_uri=https%3A%2F%2Ffacturas.example%2Fcb")
    assert _mail(BASE, "Acepte aquí: " + link, tmp_path)["oauth_consent_link"] == "high"
    assert "oauth_consent_link" not in _mail(BASE, link.replace("facturas.example", "outlook.office.com"), tmp_path)


def test_an_attachment_that_few_people_open(tmp_path: Path) -> None:
    res: dict = {"findings": []}
    for n in ("factura.ace", "visor.rdp", "factura.pdf"):
        mail._flag_attachment(n, res)
    assert {(f["rule"], f["severity"]) for f in res["findings"]} == {("unusual_archive_attachment", "medium"), ("dangerous_attachment", "high")}


def test_the_samples(tmp_path: Path) -> None:
    import samplegen
    ms = samplegen.load()
    assert _page(ms.clickfix_page_html().decode())["html_clickfix"] == "high"
    p = tmp_path / "f.eml"
    p.write_bytes(ms.device_code_eml())
    m = mail.analyze(p, ".eml", None)
    assert "device_code_phishing" in {f["rule"] for f in mail_rules.analyze(p, ".eml", m, None)["findings"]}
    assert "parse_error" not in {f["rule"] for f in m["findings"]}
