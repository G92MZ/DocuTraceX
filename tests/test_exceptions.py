"""The analyst's exceptions. Every publisher, file and finding is invented."""

from __future__ import annotations

import io

import pytest

from docutracex import cases, exceptions, marks, verdict
from docutracex.config import settings
from docutracex.storage import CasePaths, read_json, write_json

SIG = {"status": "valid", "signer": {"subject": 'CN="Acme Software, S.L.", O="Acme Software, S.L.", C=ES'}}
A, B = "a" * 64, "b" * 64


def F(rule: str, location: str = "file:kit.exe", detail: str = "x", severity: str = "high", source: str = "pe") -> dict:
    return {"id": f"{rule}@{location}", "source": source, "rule": rule, "severity": severity, "detail": detail, "location": location, "evidence": ""}


FOUND = [F("pe_packed"), F("pe_inject", "nested:dentro.dll"), F("pe_inject", "nested:kit.zip › otro.dll"), F("js_exec", "nested:doble.js", "Runs https://visor.example/a", source="javascript"),
         F("ps_exec", "nested:desconocido.ps1", source="powershell")]


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    m = cases.create_case(io.BytesIO(b"MZ"), "kit.exe", cases_dir=tmp_path / "cases")
    p = CasePaths(m["analysis_id"], cases_dir=tmp_path / "cases")
    write_json(p.subresult("findings"), {"findings": FOUND})
    write_json(p.subresult("pe"), {"items": [{"filename": "kit.exe", "lief": {"authenticode": SIG}}]})
    write_json(p.subresult("nested"), {"tree": [
        {"filename": "dentro.dll", "sha256": A, "stored_path": "extracted/x/dentro.dll", "view_id": "0123456789abcdef-abcdef"},
        {"filename": "kit.zip", "sha256": B, "children": [{"filename": "otro.dll", "sha256": "c" * 64}]},
        {"filename": "doble.js", "sha256": "d" * 64}, {"filename": "x", "children": [{"filename": "doble.js", "sha256": "e" * 64}]}]})
    write_json(p.results_dir / "nested_views" / "0123456789abcdef-abcdef.json",
               {"chain": "dentro.dll", "filename": "dentro.dll", "sha256": A, "findings": [F("pe_inject", "file:dentro.dll")],
                "modules": {"pe": {"items": [{"sha256": A, "signature": {**SIG, "status": "hash_mismatch"}}]}}})
    return m["analysis_id"], p


def silenced(p: CasePaths) -> list[str]:
    return [f["id"] for f in marks.case_findings(p) if f.get("silenced")]


@pytest.mark.parametrize(("exc", "want"), [
    ({"rule": "pe_packed", "when": "always"}, ["pe_packed@file:kit.exe"]),
    ({"rule": "pe_*", "source": "PE", "when": "always"}, [f["id"] for f in FOUND[:3]]),
    ({"rule": "pe_packed", "source": "lief", "when": "always"}, []),
    ({"rule": "*", "when": "signer", "value": "acme software, s.l."}, ["pe_packed@file:kit.exe"]),           # the other signature does not verify
    ({"rule": "*", "when": "signer", "value": "Acme"}, []),                                                 # a part of the name is another publisher
    ({"rule": "pe_inject", "when": "sha256", "value": A.upper()}, ["pe_inject@nested:dentro.dll"]),
    ({"rule": "*", "when": "sha256", "value": B}, ["pe_inject@nested:kit.zip › otro.dll"]),                # what it contains goes with it
    ({"rule": "*", "when": "file", "value": "*.dll"}, ["pe_inject@nested:dentro.dll", "pe_inject@nested:kit.zip › otro.dll"]),
    ({"rule": "*", "when": "sha256", "value": "d" * 64}, []),                                              # two files with that name
    ({"rule": "js_exec", "when": "text", "value": "VISOR.example"}, ["js_exec@nested:doble.js"]),
    ({"rule": "ps_exec", "when": "file", "value": "desconocido.ps1"}, [])])                                  # a file that is not in the case
def test_what_is_silenced(case, exc: dict, want: list) -> None:
    _aid, p = case
    exceptions.add(exc)
    assert silenced(p) == want


@pytest.mark.parametrize("exc", [
    {"rule": "", "when": "always"}, {"rule": "*", "when": "always"}, {"rule": "**", "when": "always"}, {"rule": "a", "when": "nunca"}, {"rule": "a", "when": "sha256", "value": "abc"},
    {"rule": "a", "when": "signer", "value": " "}, {"rule": "a", "when": "file", "value": "*.*"}, {"rule": "a", "when": "text", "value": "a*"}])
def test_what_is_not_accepted(case, exc: dict) -> None:
    with pytest.raises(exceptions.ExceptionError):
        exceptions.add(exc)
    assert exceptions.listed() == []


def test_marks_win_and_nothing_is_lost(case) -> None:
    aid, p = case
    assert verdict.of_case(p)["level"] == "malicious"
    e = exceptions.add({"rule": "*", "when": "text", "value": "runs"})
    exceptions.add({"rule": "p*", "when": "always", "note": "nuestro instalador"})
    assert exceptions.add({"rule": "p*", "when": "always"})["note"] == "nuestro instalador" and len(exceptions.listed()) == 2      # not twice
    assert len(silenced(p)) == 5 == len(marks.case_findings(p)) and verdict.of_case(p)["level"] == "none"
    marks.set_mark(p, "pe_packed@file:kit.exe", "true_positive")
    assert "pe_packed@file:kit.exe" not in silenced(p) and verdict.of_case(p)["level"] == "malicious"
    exceptions.change(e["id"], {"enabled": False})
    assert "js_exec@nested:doble.js" not in silenced(p)
    exceptions.remove(e["id"])
    assert [x["rule"] for x in exceptions.listed()] == ["p*"]


def test_the_pages_and_the_list_of_cases(case) -> None:
    from fastapi.testclient import TestClient

    from docutracex import ai_overview, mdreport
    from docutracex.app import create_app
    aid, p = case
    c = TestClient(create_app())
    o = c.get(f"/api/cases/{aid}/exception-options/pe_packed@file:kit.exe").json()
    assert o["signers"] == ["Acme Software, S.L."] and o["file"] == "kit.exe" and o["rule"] == "pe_packed"
    assert c.get(f"/api/cases/{aid}/exception-options/pe_inject@nested:dentro.dll").json()["signers"] == []
    e = c.post("/api/settings/exceptions", json={"rule": "p*", "source": "", "when": "always", "note": "nuestro"}).json()
    c.post("/api/settings/exceptions", json={"rule": "js_*", "when": "always"})
    exceptions.refresh_cases()
    assert read_json(p.summary)["verdict"] == "none"
    d = c.get(f"/api/cases/{aid}/components").json()
    assert len(d["findings"]) == 5 and all("nuestro" in f["silenced"]["why"] for f in d["findings"] if f["rule"].startswith("p"))
    assert d["verdict"]["level"] == "none" and d["attack"]["techniques"] == []
    v = c.get(f"/api/cases/{aid}/nested/0123456789abcdef-abcdef/components").json()
    assert v["findings"][0]["silenced"] and v["verdict"]["level"] == "none"
    assert "Silenced by your exceptions (5)" in mdreport.build_one(aid, "findings")["markdown"]
    assert ai_overview._findings(aid, p)["silenced_by_exceptions"] == 5
    assert c.get("/api/settings/exceptions").json()["exceptions"][0]["said"] == "p*, always (nuestro)"
    assert c.put(f"/api/settings/exceptions/{e['id']}", json={"rule": "*"}).status_code == 400
    assert c.delete(f"/api/settings/exceptions/{e['id']}").json() == {"removed": e["id"]}
    assert c.delete("/api/settings/exceptions/nada").status_code == 404


def test_publishers() -> None:
    assert exceptions.publishers(SIG) == ["Acme Software, S.L."]
    assert exceptions.publishers({**SIG, "status": "not_trusted"}) == [] and exceptions.publishers(None) == []
