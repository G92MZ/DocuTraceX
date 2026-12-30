"""Clean means proof: with nothing against it, a message is clean only when the sender is vouched for and it asks for nothing."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "scripts")]
from mail_battery import DECEPTIVE, msg, verdicts  # noqa: E402

from docutracex import appsettings, mailengine, verdict  # noqa: E402
from docutracex.config import settings  # noqa: E402
from docutracex.parsers import mail, mail_rules  # noqa: E402

INSIDE, OUTSIDE = "Laura Paz <laura@corp.example>", "Laura Paz <laura@advisers.example>"


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "tools_dir", tmp_path / "tools")
    monkeypatch.setattr(appsettings, "email_settings", lambda: {"own_domains": [], "brands": []})
    mailengine._load_rules.cache_clear()


def _verdict(tmp_path: Path, raw: bytes) -> dict:
    p = tmp_path / "m.eml"
    p.write_bytes(raw)
    return mail_rules.analyze(p, ".eml", mail.analyze(p, ".eml", tmp_path / "x"), tmp_path)["verdict"]


@pytest.mark.parametrize(("args", "kw", "level", "why"), [
    ((INSIDE, "Actas", "Te paso las actas."), {}, "clean", ""),
    ((OUTSIDE, "Actas", "Te paso las actas."), {}, "clean", ""),
    ((INSIDE, "Factura", "Hay que pagar la factura 118."), {}, "clean", ""),
    ((OUTSIDE, "Factura", "Hay que pagar la factura 118."), {}, "inconclusive", "money"),
    ((OUTSIDE, "Hola", "Necesito tu contrasena."), {}, "inconclusive", "data"),
    ((OUTSIDE, "Hola", "Andas por ahi?"), {}, "inconclusive", "answer"),
    ((OUTSIDE, "Foto", "Mira."), {"link": "https://advisers.example/f", "label": "Foto"}, "inconclusive", "links"),
    ((OUTSIDE, "Actas", "Te paso las actas."), {"auth": "none"}, "inconclusive", "vouches"),
    (("Laura <laura.paz.1@gmail.com>", "Actas", "Te paso las actas."), {}, "inconclusive", "webmail"),
    (("DHL <noreply@dhl.com>", "Tu envio", "Llega hoy."), {"link": "https://www.dhl.com/t", "label": "Seguir"}, "clean", ""),
    (("PayPal <service@paypal.com>", "Invoice", "You paid 499 USD. To cancel call +1 (808) 555-0142."), {}, "inconclusive", "phone number"),
])
def test_when_it_is_clean(tmp_path: Path, args: tuple, kw: dict, level: str, why: str) -> None:
    v = _verdict(tmp_path, msg(*args, **kw))
    assert v["verdict"] == level, v
    assert bool(v["doubts"]) is (level == "inconclusive") and why in " ".join(v["doubts"])


def test_no_deceptive_message_of_the_battery_is_clean() -> None:
    assert not [n for n, v in verdicts()["deceptive"].items() if v["verdict"] == "clean"] and len(DECEPTIVE) > 70


def test_doubts_do_not_accuse() -> None:
    v = mailengine.verdict([{"id": "x", "score": 20, "why": "", "kind": "rule"}], ["a doubt"])
    assert v["verdict"] == "suspicious" and v["score"] == 20 and v["doubts"] == []           # with signals, the signals speak
    assert mailengine.verdict([])["verdict"] == "clean"                                        # called without them, as before
    weak = [{"id": f"w{i}", "score": 4, "why": "", "kind": "check"} for i in range(2)] + [{"id": "l", "score": -10, "why": "", "kind": "rule"}]
    assert mailengine.verdict(weak)["verdict"] == "inconclusive"


def test_the_case_says_it_too() -> None:
    case = verdict.build([], {"mailrules": {"verdict": {"verdict": "inconclusive", "doubts": ["it is about money"]}}})
    assert case["level"] == "inconclusive" and "it is about money" in case["why"] and "sandbox" not in case["summary"]
    encrypted = verdict.build([{"id": "1", "rule": "encrypted_archive", "severity": "medium", "detail": "ZIP archive is password protected"}],
                              {"mailrules": {"verdict": {"verdict": "inconclusive", "doubts": ["x"]}}})
    assert "could not be read" in encrypted["why"]


def test_sample(tmp_path: Path) -> None:
    import make_samples as ms
    v = _verdict(tmp_path, ms.plain_request_eml())
    assert v["verdict"] == "inconclusive" and v["score"] == 0 and v["doubts"]
