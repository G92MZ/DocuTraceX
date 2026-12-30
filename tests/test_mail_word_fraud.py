"""Fraud with words only: what tells it from the ordinary mail that uses the same words."""

from __future__ import annotations

import re
import sys
import time
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "scripts")]
from mail_battery import msg  # noqa: E402

from docutracex import appsettings, mailengine  # noqa: E402
from docutracex.config import settings  # noqa: E402
from docutracex.parsers import mail, mail_rules  # noqa: E402


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "tools_dir", tmp_path / "tools")
    monkeypatch.setattr(appsettings, "email_settings", lambda: {"own_domains": [], "brands": []})
    mailengine._load_rules.cache_clear()


def _run(tmp_path: Path, raw: bytes) -> dict:
    p = tmp_path / "m.eml"
    p.write_bytes(raw)
    return mail_rules.analyze(p, ".eml", mail.analyze(p, ".eml", tmp_path / "x"), tmp_path)


def _rules(tmp_path: Path, *a, **kw) -> set[str]:
    return {m["id"] for m in _run(tmp_path, msg(*a, **kw))["engine"]["matched"]}


PAY = "I have changed banks and need to update my direct deposit for this month's payroll."


def test_the_same_words_from_the_same_company_are_ordinary(tmp_path: Path) -> None:
    assert "bec_payroll_change" in _rules(tmp_path, "Tom Lee <t.lee@personal-mail.example>", "Payroll", PAY)
    assert not {"bec_payroll_change", "bec_bank_details_change"} & _rules(tmp_path, "Tom Lee <t.lee@corp.example>", "Payroll", PAY)
    assert not {"bec_payroll_change", "bec_bank_details_change"} & _rules(tmp_path, "Tom Lee <t.lee@hr.corp.example>", "Payroll", PAY)
    # the same domain in the From, but it failed: it is not the company
    assert "bec_payroll_change" in _rules(tmp_path, "Tom Lee <t.lee@corp.example>", "Payroll", PAY, auth="fail")
    # two people of the same free webmail are not a company
    assert "bec_payroll_change" in _rules(tmp_path, "Tom Lee <t.lee@gmail.com>", "Payroll", PAY, to="Ana <ana@gmail.com>")


def test_words_in_disguise_are_read(tmp_path: Path) -> None:
    bold = "".join(chr(0x1D5EE + ord(c) - 97) if c.islower() else c for c in "claim your free spins, casino bonus")
    assert "gambling_crypto_lure" in _rules(tmp_path, "Club <a@shop.example>", "Hi", bold, link="https://shop.example/x", label="Go")


def test_bank_details_that_do_not_change(tmp_path: Path) -> None:
    for text in ("Forma de pago: transferencia. IBAN ES00 0000 0000 0000 0000 0000, SWIFT XXXXESMM.", "La cuenta bancaria no cambia.",
                 "Avisame si algun empleado ha cambiado de cuenta.", "Hemos actualizado las condiciones de tu cuenta."):
        assert "bec_bank_details_change" not in _rules(tmp_path, "Suministros <a@supplier.example>", "Factura", text), text


@pytest.mark.parametrize("text", ["Call 808-555-0142.", "Call +1 (808) 555-0142.", "Llame al 900 000 000.", "Tel. 910 000 000, gracias", "(call 808-555-0142)"])
def test_a_phone_at_the_end_of_a_sentence_is_read(tmp_path: Path, text: str) -> None:
    assert _run(tmp_path, msg("A <a@shop.example>", "Hi", text))["engine"]["facts"]["body"]["phones"]


@pytest.mark.parametrize("text", ["Version 10.20.30.40.", "See 2026-12-30.", "Total 1.250.000,50 EUR"])
def test_what_is_no_phone(tmp_path: Path, text: str) -> None:
    assert not _run(tmp_path, msg("A <a@shop.example>", "Hi", text))["engine"]["facts"]["body"]["phones"]


def test_free_webmail_is_no_known_company(tmp_path: Path) -> None:
    assert _run(tmp_path, msg("Netflix <info@netflix.com>", "Hi", "Hi"))["engine"]["facts"]["sender"]["known"]
    for dom in ("gmail.com", "outlook.com", "icloud.com"):
        assert not _run(tmp_path, msg(f"A <a@{dom}>", "Hi", "Hi"))["engine"]["facts"]["sender"]["known"], dom


def test_a_brand_in_cherokee_letters_and_invisible_marks() -> None:
    from docutracex import brandlist
    assert brandlist.plain("\U000e0139\u13b7icrosof\U000e0139t Bill Services") == "microsoft bill services"


def test_every_documented_sender_fact_is_there(tmp_path: Path) -> None:
    """A fact that goes missing silences its rules without an error."""
    from docutracex import mailengine
    listed = mailengine.__doc__.replace("\n", " ").split("sender.{", 1)[1].split("}", 1)[0]
    names = [n.strip() for n in re.sub(r"\([^)]*\)", "", listed).split(",")]
    got = _run(tmp_path, msg("IT Service Desk <a@shop.example>", "Hi", "Hi"))["engine"]["facts"]["sender"]
    assert len(names) > 15 and [n for n in names if n not in got] == []
    assert got["it_desk"]


def test_sample(tmp_path: Path) -> None:
    import make_samples as ms
    res = _run(tmp_path, ms.payroll_diversion_eml())
    assert {"bec_payroll_change", "bec_bank_details_change"} <= {f["rule"] for f in res["findings"]} and res["verdict"]["verdict"] == "phishing"


def test_no_lexicon_gets_stuck() -> None:
    lex = mailengine.rules()["_lex"]
    for text in ("a " * 30000, "your account the bank payment to the " * 1600, "cambio " * 8000, "a" * 60000, "pay to another " * 4000, "congratulations " * 4000):
        t = time.perf_counter()
        for rx in lex.values():
            rx.search(text)
        assert time.perf_counter() - t < 5
