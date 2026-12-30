"""The analyst's own list of trusted senders: it counts only when the message is authenticated, and it hides no signal."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "scripts")]
from mail_battery import msg  # noqa: E402

from docutracex import appsettings, mailtrust  # noqa: E402
from docutracex.parsers import mail, mail_rules  # noqa: E402

LIST = ["supplier.example", "jane.doe@gmail.com"]
SUPPLIER = "Supplier <billing@supplier.example>"
INVOICE = ("Invoice 118", "Your invoice 118 for 240 EUR is ready.", "https://portal.supplier.example/118", "See it")


def _run(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw: bytes, trusted: list[str] = LIST) -> dict:
    monkeypatch.setattr(appsettings, "email_settings", lambda: {"own_domains": [], "brands": [], "trusted_senders": trusted})
    p = tmp_path / "m.eml"
    p.write_bytes(raw)
    return mail_rules.analyze(p, ".eml", mail.analyze(p, ".eml", tmp_path / "x"), tmp_path)


def _verdict(*a: object) -> str:
    return _run(*a)["verdict"]["verdict"]  # type: ignore[arg-type]


def test_an_authenticated_trusted_sender_can_be_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _verdict(tmp_path, monkeypatch, msg(SUPPLIER, *INVOICE), []) == "inconclusive"
    res = _run(tmp_path, monkeypatch, msg(SUPPLIER, *INVOICE))
    assert res["verdict"]["verdict"] == "clean" and res["engine"]["facts"]["sender"]["trusted"] == "supplier.example"
    assert _verdict(tmp_path, monkeypatch, msg("Billing <a@mail.supplier.example>", *INVOICE)) == "clean"


@pytest.mark.parametrize("auth", ["fail", "none", "softfail"])
def test_the_name_alone_is_worth_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, auth: str) -> None:
    res = _run(tmp_path, monkeypatch, msg(SUPPLIER, *INVOICE, auth=auth))
    assert res["verdict"]["verdict"] != "clean" and res["engine"]["facts"]["sender"]["trusted"] == ""
    assert any("your list" in d for d in res["engine"]["doubts"])


@pytest.mark.parametrize("sender", ["A <a@notsupplier.example>", "A <a@supplier.example.evil.example>", "Supplier <a@suppl1er.example>"])
def test_names_that_only_look_like_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sender: str) -> None:
    assert _verdict(tmp_path, monkeypatch, msg(sender, *INVOICE)) != "clean"


@pytest.mark.parametrize("subject, text", [
    ("Invoice 118", "We have changed our bank account. Please pay invoice 118 to the new account ES91 2100 0418 4502 0005 1332."),
    ("Pago factura 118", "Os pedimos que el abono de la factura 118 se haga en la cuenta que figura en el adjunto y no en la habitual."),
    ("Hello", "I need you to buy some gift cards for the staff today."),
    ("Hola", "¿Andas por ahí? Te necesito para una cosa rápida, no comentes nada con el equipo."),
    ("Mailbox", "Please send me your password to confirm it."),
])
def test_what_a_stolen_account_asks_for_is_never_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, subject: str, text: str) -> None:
    assert _verdict(tmp_path, monkeypatch, msg(SUPPLIER, subject, text)) != "clean"


def test_a_link_to_another_site_is_not_clean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert _verdict(tmp_path, monkeypatch, msg(SUPPLIER, "Invoice", "See the invoice.", "https://files.elsewhere.example/1", "Open")) != "clean"


def test_the_list_lowers_no_score(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    raw = msg(SUPPLIER, "Invoice 118", "We have changed our bank account. Pay to the new account ES91 2100 0418 4502 0005 1332.")
    a, b = (_run(tmp_path, monkeypatch, raw, t)["verdict"] for t in ([], LIST))
    assert (a["score"], a["raised"], a["verdict"]) == (b["score"], b["raised"], b["verdict"])


def test_one_webmail_address_does_not_trust_the_rest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    text = ("Photos", "Here are the photos of the event, thank you.")
    assert _verdict(tmp_path, monkeypatch, msg("Jane <jane.doe@gmail.com>", *text)) == "clean"
    assert _verdict(tmp_path, monkeypatch, msg("Jane <jane.d0e@gmail.com>", *text)) != "clean"


def test_a_body_hash_is_no_proof() -> None:
    assert not mailtrust.verified({"dmarc": "", "dkim": "", "dkim_aligned_pass": True})
    assert mailtrust.verified({"dmarc": "none", "dkim": "pass", "dkim_aligned_pass": True})


def test_what_cannot_be_trusted_whole() -> None:
    good, bad = mailtrust.parse(["Supplier.example", "@b.example", "gmail.com", "a@gmail.com", "co.uk", "com", "onmicrosoft.com",
                                 "x.onmicrosoft.com", "foo bar", "", "supplier.example"])
    assert good == ["a@gmail.com", "b.example", "supplier.example", "x.onmicrosoft.com"]
    assert [b["entry"] for b in bad] == ["gmail.com", "co.uk", "com", "onmicrosoft.com", "foo bar"] and all(b["why"] for b in bad)


@pytest.mark.parametrize("entry", ["-a.example", "a-.example", "a..example", ".example", "a.1", "a" * 64 + ".example", "0." * 50_000, "a." * 130 + "example", "x@a..example"])
def test_what_is_no_domain(entry: str) -> None:
    import time
    t = time.time()
    good, bad = mailtrust.parse([entry])
    assert good == [] and "not a domain" in bad[0]["why"] and time.time() - t < 1


def test_settings_keep_the_list_when_it_is_not_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    store: dict = {}
    monkeypatch.setattr(appsettings, "load", lambda: dict(store))
    monkeypatch.setattr(appsettings, "save", lambda d: store.update(d))
    r = appsettings.set_email_settings(["corp.example"], [], None, ["supplier.example", "gmail.com"])
    assert r["trusted_senders"] == ["supplier.example"] and r["trusted_rejected"][0]["entry"] == "gmail.com"
    assert appsettings.set_email_settings(["corp.example"], ["corp"])["trusted_senders"] == ["supplier.example"]
    assert appsettings.set_email_settings([], [], None, [])["trusted_senders"] == []


def test_sample(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import make_samples as ms
    raw = ms.trusted_supplier_eml()
    assert _verdict(tmp_path, monkeypatch, raw, []) == "inconclusive"
    assert _verdict(tmp_path, monkeypatch, raw, ["suministros-norte.example"]) == "clean"
