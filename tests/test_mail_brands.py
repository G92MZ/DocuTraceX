"""Who the sender says it is, against the domain it writes from (brandlist)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

from docutracex import brandlist as b, mailengine, mailintel  # noqa: E402
from docutracex.config import settings  # noqa: E402


@pytest.fixture(autouse=True)
def _tools(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(settings, "tools_dir", tmp_path)
    return tmp_path


@pytest.mark.parametrize(("display", "domain", "brand"), [
    ("Agencia Tributaria", "shop.example", "agencia tributaria"), ("DHL Express", "shop.example", "dhl express"),
    ("McAfee\u2122", "shop.example", "mcafee"), ("C o i n b a s e", "shop.example", "coinbase"),
    ("\u0391m\u0430z\u03bfn", "shop.example", "amazon"),                                      # Greek and Cyrillic letters
    ("\U0001d5e1\U0001d5f2\U0001d601\U0001d5f3\U0001d5f9\U0001d5f6\U0001d605", "shop.example", "netflix"),      # mathematical bold
    ("Correios", "correios", "correios"), ("Netflix", "netflix-login.example", "netflix"),
    # its own domains, and what is not the brand speaking
    ("DHL Express", "dhl.com", ""), ("DHL Paket", "news.dhl.de", ""), ("Zalando", "zalando.fr", ""), ("Spotify", "spotifymail.com", ""),
    ("Peter Chase", "advisers.example", ""), ("Luis Correos", "advisers.example", ""), ("Consultora, partner de Microsoft", "advisers.example", ""),
    ("Visor News for Apple", "visor.example", ""), ("", "shop.example", ""), ("Laura Paz", "shop.example", ""),
])
def test_brand_in_the_senders_name(display: str, domain: str, brand: str) -> None:
    assert mailengine._brand_in_display(display, domain, []) == brand


def test_brands_of_settings() -> None:
    assert mailengine._brand_in_display("Soporte Visorio", "shop.example", ["visorio"]) == "visorio"
    assert not mailengine._brand_in_display("Soporte Visorio", "visorio.example", ["visorio"])


def test_downloaded_list(_tools: Path) -> None:
    data = [["Contoso Bank", {"domain": "contosobank.example", "additional-domains": ["contoso.example"], "keywords": ["banking"]}],
            ["Fabrikam", {"domain": "fabrikam.example"}], ["Bill", {"domain": "bill.example"}], ["Monster", {"domain": "monster.example"}],
            ["Broken"], "x", ["No domain", {}], ["Odd", {"domain": "a b\tc"}]]
    rows = mailintel.parse("brands", json.dumps(data))
    assert "contoso.example\tContoso Bank" in rows and not any("\tOdd" in r for r in rows) and mailintel.parse("brands", "<html>") == set()
    d = _tools / "mailintel"
    d.mkdir()
    (d / "brands.txt").write_text("\n".join(rows), encoding="utf-8")
    assert mailintel.in_list("brands", "contoso.example")
    assert b.named("Contoso Bank Support") and b.named("Fabrikam notifications")
    assert not b.named("Bill") and not b.named("Monster") and not b.named("Ana from Fabrikam")     # a person, a word, somebody of the company
    assert b.sure("contoso bank") and not b.sure("fabrikam")
    assert b.belongs("mail.contoso.example", *b.named("Contoso Bank"))


@pytest.mark.parametrize(("domain", "expected"), [("costco.com", True), ("costco.fr", True), ("costcotravel.com", True), ("costco-support.com", False),
                                                  ("costcowholesalecentre.com", False), ("costco.top", False), ("costco", False), ("%costco.com", False)])
def test_belongs(domain: str, expected: bool) -> None:
    assert b.belongs(domain, "costco", {"costco.com"}) is expected


def test_sample(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import make_samples as ms

    from docutracex import appsettings
    from docutracex.parsers import mail, mail_rules
    monkeypatch.setattr(appsettings, "email_settings", lambda: {"own_domains": [], "brands": []})
    p = tmp_path / "m.eml"
    p.write_bytes(ms.brand_impersonation_eml())
    res = mail_rules.analyze(p, ".eml", mail.analyze(p, ".eml", tmp_path / "x"), tmp_path)
    assert {"brand_display_name_mismatch", "brand_impersonation_link", "invisible_characters"} <= {f["rule"] for f in res["findings"]}
    assert res["verdict"]["verdict"] == "phishing"
