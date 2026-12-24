"""ATT&CK techniques of a case. Findings are invented."""

from __future__ import annotations

import io
import json
import re
from pathlib import Path

import pytest

from docutracex import attack_ids, attackview, cases, marks, mdreport
from docutracex.config import settings
from docutracex.storage import CasePaths, write_json

F = [{"id": "1", "source": "powershell", "rule": "a", "severity": "high", "detail": "Runs hidden (T1059.001, T1564.003)", "location": "x.ps1"},
     {"id": "2", "source": "batch", "rule": "b", "severity": "medium", "detail": "Creates a task (T1053.005)", "location": "y.bat"},
     {"id": "3", "source": "msi", "rule": "c", "severity": "low", "detail": "Runs PowerShell", "attack": ["T1086"], "location": "z.msi"},
     {"id": "4", "source": "pdf", "rule": "d", "severity": "high", "detail": "Not a technique: AT1059.001 T1059.0011 T1999", "location": ""},
     {"id": "5", "source": "html", "rule": "e", "severity": "high", "detail": "Marked wrong (T1189)", "location": "", "mark": {"state": "false_positive"}}]


def test_techniques_by_tactic() -> None:
    v = attackview.build(F, {"pe": {"items": [{"filename": "a.exe", "capa": {"capabilities": [{"name": "check mutex", "attack": [{"id": "T1480.002"}, {"id": ""}]}]}}]}})
    by = {t["id"]: t for t in v["techniques"]}
    assert set(by) == {"T1059.001", "T1564.003", "T1053.005", "T1480.002"}
    assert by["T1059.001"]["count"] == 2 and by["T1059.001"]["severity"] == "high"                     # T1086 is T1059.001 today
    assert by["T1059.001"]["name"] == "Command and Scripting Interpreter: PowerShell"
    assert by["T1480.002"]["proofs"][0] == {"severity": "info", "source": "capa", "rule": "capability", "detail": "check mutex", "location": "a.exe", "mark": "unreviewed"}
    tactics = {t["name"]: t["techniques"] for t in v["tactics"]}
    assert "T1053.005" in tactics["Execution"] and "T1053.005" in tactics["Persistence"] and "Impact" not in tactics
    assert attackview.build([])["techniques"] == []


def test_layer_for_navigator() -> None:
    lay = attackview.layer(attackview.build(F), "a.ps1", "abc", "0" * 64)
    ids = {t["techniqueID"]: t for t in lay["techniques"]}
    assert lay["domain"] == "enterprise-attack" and lay["versions"]["layer"] == "4.5"
    assert ids["T1059.001"]["score"] == 100 and "Runs hidden" in ids["T1059.001"]["comment"]
    assert ids["T1059"]["showSubtechniques"] and "score" not in ids["T1059"]                            # only so that the page opens it


def test_the_table_knows_every_technique_the_rules_name() -> None:
    known = attackview.table()["techniques"]
    assert attackview.table()["version"] == attack_ids.VERSION and len(known) > 600
    root = Path(attackview.__file__).parent
    seen = {t for p in [*root.rglob("*.py"), *root.rglob("*.yml")] if p.name != "attack_ids.py" for t in attackview._ID.findall(p.read_text("utf-8"))}
    assert sorted(t for t in seen if t not in known) == []


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(b"hola"), "factura junio.ps1", cases_dir=tmp_path)
    p = CasePaths(m["analysis_id"], cases_dir=tmp_path)
    write_json(p.subresult("findings"), {"findings": [{k: v for k, v in f.items() if k != "mark"} for f in F]})
    marks.set_mark(p, "5", "false_positive")
    marks.set_mark(p, "2", "true_positive")
    return m["analysis_id"]


def test_the_case_page_the_download_and_the_reports(case) -> None:
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    from docutracex.report import build_report_html
    c = TestClient(create_app())
    got = c.get(f"/api/cases/{case}/components").json()["attack"]
    assert {t["id"] for t in got["techniques"]} == {"T1059.001", "T1564.003", "T1053.005"}
    assert next(t for t in got["techniques"] if t["id"] == "T1053.005")["confirmed"]
    r = c.get(f"/api/cases/{case}/attack.json")
    assert r.status_code == 200 and "attack_factura_junio.json" in r.headers["Content-Disposition"]
    assert "T1189" not in json.dumps(r.json()) and c.get("/api/cases/nada/attack.json").status_code == 404
    html = build_report_html(case)
    assert "Scheduled Task" in html and "Hide Artifacts" not in html                                     # only what was confirmed
    md = mdreport.build_one(case, "attack")["markdown"]
    assert re.search(r"T1564\.003 \| Hide Artifacts: Hidden Window \| Stealth", md)
