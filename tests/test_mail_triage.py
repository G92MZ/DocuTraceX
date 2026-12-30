"""An email in one small answer (``mailtriage``): it can be closed only when nothing at all is left open."""

from __future__ import annotations

import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path[:0] = [str(Path(__file__).resolve().parent), str(Path(__file__).resolve().parent.parent / "scripts")]
from mail_battery import DECEPTIVE, NEWS, msg  # noqa: E402

from docutracex import ai_tools, analyze, appsettings, cases, mailtriage  # noqa: E402
from docutracex import marks as marks_service  # noqa: E402
from docutracex.config import settings  # noqa: E402
from docutracex.storage import CasePaths, read_json, write_json  # noqa: E402

GOOD = msg("Garden Shop <news@shop.example>", "Winter plants", "The winter plants are here.", "https://news.shop.example/winter", "See them", headers=NEWS)


@pytest.fixture(autouse=True)
def _here(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    monkeypatch.setattr(appsettings, "email_settings", lambda: {"own_domains": [], "brands": [], "trusted_senders": []})
    monkeypatch.setenv("DOCUTRACEX_TENANT_LOOKUP", "0")


def _case(raw: bytes, name: str = "m.eml") -> CasePaths:
    m = cases.create_case(io.BytesIO(raw), name, cases_dir=settings.cases_dir)
    analyze.analyze_case(settings.cases_dir / m["analysis_id"])
    return CasePaths(m["analysis_id"])


def test_a_clean_message_can_be_closed_until_something_is_open() -> None:
    p = _case(GOOD)
    r = mailtriage.build(p)
    assert r["can_close"] and r["why_not"] == [] and r["verdict"] == "clean" and r["case_verdict"] == "none"
    json.dumps(r)

    def closed(sub: str, change: Any) -> list[str]:
        path = p.subresult(sub) if sub != "manifest" else p.manifest
        before = read_json(path) or {}
        write_json(path, change(json.loads(json.dumps(before))))
        got = mailtriage.build(p)
        write_json(path, before)
        assert got["can_close"] is (not got["why_not"])
        return got["why_not"]
    assert "not finished" in closed("manifest", lambda d: {**d, "state": "analyzing"})[0]
    assert "older version" in closed("mailrules", lambda d: {**d, "engine": {k: v for k, v in d["engine"].items() if k != "doubts"}})[0]
    assert "older version" in closed("mailrules", lambda d: {})[0]
    assert any("failed" in w for w in closed("summary", lambda d: {**d, "steps": [*d["steps"], {"step": "nested: x", "status": "error"}]}))
    assert mailtriage.build(p)["can_close"]
    write_json(p.subresult("findings"), {"findings": [{"id": "f1", "severity": "low", "rule": "x", "source": "y", "detail": "z"}]})
    marks_service.set_mark(p, "f1", "suspicious", "")
    assert "an analyst marked" in mailtriage.build(p)["why_not"][0]


def test_bad_reputation_keeps_it_open(monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import reputation
    p = _case(GOOD)
    monkeypatch.setattr(reputation, "state", lambda root: {"items": [{"kind": "domain", "value": "news.shop.example", "verdict": "malicious"}]})
    r = mailtriage.build(p)
    assert not r["can_close"] and r["bad_reputation"][0]["value"] == "news.shop.example"


def test_a_phishing_gives_its_reasons_and_what_to_block() -> None:
    r = mailtriage.build(_case(DECEPTIVE["brand/parcel customs fee (es)"]))
    assert not r["can_close"] and r["verdict"] in ("suspicious", "phishing") and r["raised"][0]["id"]
    roles = {i["value"]: i["role"] for i in r["iocs"]}
    assert roles["track.shop-one.example"] == "link" and roles["info@shop-one.example"] == "sender"
    assert not any("corp.example" in v for v in roles) and r["iocs_own_left_out"]      # the recipient's own is not to be blocked
    assert r["message"]["from"] == "info@shop-one.example" and r["message"]["dmarc"] == "pass"


def test_well_known_domains_say_so() -> None:
    r = mailtriage.build(_case(msg("A <a@shop.example>", "Form", "Fill it in.", "https://docs.google.com/forms/d/1", "Open")))
    known = {i["value"]: i["well_known"] for i in r["iocs"]}
    assert known["docs.google.com"] and not known["shop.example"]


def test_a_reported_message_is_not_the_one_outside() -> None:
    import make_samples as ms
    assert ms.forwarded_phish_eml() == ms.forwarded_phish_eml()
    r = mailtriage.build(_case(ms.forwarded_phish_eml()))
    assert r["verdict"] == "inconclusive" and not r["can_close"] and any("attached" in w for w in r["why_not"])


@pytest.mark.parametrize("prefix", ["RV", "Fwd", "WG", "TR"])
def test_a_forward_from_a_colleague(prefix: str) -> None:
    text = "FYI\n\nFrom: DHL Express <info@shop-one.example>\nSent: Monday, 28 December 2026 10:00\nTo: Luis\nSubject: Parcel\n\nYour parcel is here."
    r = mailtriage.build(_case(msg("Luis <luis@corp.example>", f"{prefix}: Parcel", text)))
    assert not r["can_close"] and any("forwards" in w for w in r["why_not"]), r["why_not"]


def test_what_is_not_an_email_cannot_be_closed() -> None:
    r = mailtriage.build(_case(b"hello", "a.txt"))
    assert not r["can_close"] and not r["is_email"] and r["message"] is None


def test_the_api_and_the_tool_give_the_same() -> None:
    from docutracex.api import cases as api
    p = _case(GOOD)
    cid = p.root.name
    assert api.triage(cid) == ai_tools.run_tool("get_email_triage", {"case_id": cid}) == mailtriage.build(p)
    assert "error" in ai_tools.run_tool("get_email_triage", {"case_id": "../x"})
    with pytest.raises(api.HTTPException):
        api.triage("no-existe")
