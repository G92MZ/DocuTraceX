"""IOCs out of a case. Every host is invented."""

from __future__ import annotations

import csv
import io
import json

import pytest

from docutracex import cases, iocexport, marks
from docutracex.config import settings
from docutracex.storage import CasePaths, write_json

IOCS = [("url", "https://visor.example/a.b?x=1"), ("domain", "visor.example"), ("ipv4", "198.51.100.7"), ("email", "ana@visor.example"),
        ("registry_key", "HKCU\\Software\\Acme's"), ("command", "=cmd|calc"), ("domain", "ruido.example"), ("named_pipe", "\\\\.\\pipe\\a")]


@pytest.fixture
def case(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(b"hola"), "factura junio.txt", cases_dir=tmp_path)
    p = CasePaths(m["analysis_id"], cases_dir=tmp_path)
    write_json(p.subresult("iocs"), {"iocs": [{"type": t, "value": v, "count": 1, "occurrences": [
        {"module": "content", "location": "text", "context": f"… {v} …"}]} for t, v in IOCS], "counts": {"total": len(IOCS)}})
    write_json(p.subresult("c2"), {"configs": [{"family": "Acme", "object": "a.exe", "finding_id": "c2x", "summary": {"C2": ["198.51.100.9:4444"]}}]})
    for detail, state in (("Domain: visor.example", "true_positive"), ("Domain: ruido.example", "false_positive")):
        f = marks.add_manual(p, "ioc", detail, "iocs", "", "medium")
        marks.set_mark(p, f["id"], state, "visto")
    return m


@pytest.mark.parametrize(("kind", "value", "want"), [
    ("url", "https://visor.example/a.b?x=1", "hxxps://visor[.]example/a.b?x=1"), ("domain", "visor.example", "visor[.]example"),
    ("ipv4", "198.51.100.7:80", "198[.]51[.]100[.]7:80"), ("email", "a.b@visor.example", "a[.]b[@]visor[.]example"),
    ("url", "ftp://visor.example/a", "ftp://visor[.]example/a"), ("filepath", "C:\\a.exe", "C:\\a.exe")])
def test_defanged(kind: str, value: str, want: str) -> None:
    assert iocexport.defang(kind, value) == want


def test_what_goes_out(case) -> None:
    aid = case["analysis_id"]
    allv = [r["value"] for r in iocexport.rows(aid, case, "all")]
    assert "ruido.example" not in allv and "198.51.100.9:4444" in allv and case["original"]["hashes"]["sha256"] in allv
    marked = iocexport.rows(aid, case, "marked")
    assert [r["value"] for r in marked if r["source"].startswith("content")] == ["visor.example"] and not any("C2" in r["source"] for r in marked)
    assert [r["value"] for r in iocexport.rows(aid, case, "shown", [["ipv4", "198.51.100.7"], ["domain", "ruido.example"]])] == ["198.51.100.7"]
    with pytest.raises(iocexport.ExportError):
        iocexport.rows(aid, case, "todo")


def test_csv_and_text(case) -> None:
    data, name, n = iocexport.export(case["analysis_id"], case, "csv")
    got = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"))))
    assert name == "iocs_factura_junio.csv" and len(got) == n
    assert "'=cmd|calc" in [r["value"] for r in got] and "hxxps://visor[.]example/a.b?x=1" in [r["value"] for r in got]
    text = iocexport.export(case["analysis_id"], case, "txt", "shown", [["domain", "visor.example"]], False)[0]
    assert text == b"visor.example\n"


def test_stix(case) -> None:
    data, _name, n = iocexport.export(case["analysis_id"], case, "stix")
    b = json.loads(data)
    ind = {o["pattern"]: o for o in b["objects"] if o["type"] == "indicator"}
    assert len(ind) == n and b["type"] == "bundle"
    assert ind["[domain-name:value = 'visor.example']"]["indicator_types"] == ["malicious-activity"]
    assert ind["[ipv4-addr:value = '198.51.100.9']"]["indicator_types"] == ["unknown"]
    assert "[windows-registry-key:key = 'HKCU\\\\Software\\\\Acme\\'s']" in ind
    assert f"[file:hashes.'SHA-256' = '{case['original']['hashes']['sha256']}']" in ind and not any("pipe" in p for p in ind)
    assert json.loads(iocexport.export(case["analysis_id"], case, "stix")[0]) == b                 # the same ids every time


def test_the_endpoint(case) -> None:
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    c = TestClient(create_app())
    r = c.post(f"/api/cases/{case['analysis_id']}/iocs/export", json={"format": "csv", "scope": "marked"})
    assert r.status_code == 200 and r.headers["X-Count"] == "4" and "iocs_factura_junio.csv" in r.headers["Content-Disposition"]
    assert c.post(f"/api/cases/{case['analysis_id']}/iocs/export", json={"format": "exe"}).status_code == 400
