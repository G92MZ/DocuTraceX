"""Reports → Markdown (raw): every part of a case as Markdown sections."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms  # noqa: E402


def test_sections_and_downloads(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from docutracex import analyze, cases, mdreport
    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(ms.dotnet_bitmap_loader_exe(ms.dotnet_stealer_exe())), "gallery.exe",
                          cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    cid = m["analysis_id"]
    secs = {s["id"]: s for s in mdreport.build(cid)}
    assert list(secs) == [x[0] for x in mdreport.SECTIONS]
    assert all("could not build" not in s["markdown"] for s in secs.values()), \
        [k for k, s in secs.items() if "could not build" in s["markdown"]]
    assert secs["summary"]["markdown"].startswith(f"# Case {cid}")
    assert "| Severity | Mark |" in secs["findings"]["markdown"]
    assert "pixels.exe" in secs["nested"]["markdown"]
    assert "smtp.billing-portal.example" in secs["decrypted"]["markdown"]
    assert "InvoiceMailSync" in secs["dotnet"]["markdown"] and "Methods of interest" in secs["dotnet"]["markdown"]
    assert "## dotnet" in secs["modules"]["markdown"]
    c = TestClient(create_app())
    r = c.get(f"/api/cases/{cid}/mdreport")
    assert r.status_code == 200 and len(r.json()["sections"]) == len(mdreport.SECTIONS)
    f = c.get(f"/api/cases/{cid}/mdreport.md")
    assert f.status_code == 200 and "attachment" in f.headers["content-disposition"] and "# Findings" in f.text
    one = c.get(f"/api/cases/{cid}/mdreport.md?section=iocs")
    assert one.text.startswith("# IOCs") and c.get(f"/api/cases/{cid}/mdreport.md?section=x").status_code == 404
    assert c.get("/api/cases/nope/mdreport").status_code == 404


def test_markdown_export_is_never_truncated(tmp_path, monkeypatch) -> None:
    """The export is read whole by an LLM: no section or raw module is cut, however large."""
    import json as _json

    from docutracex import ai_tools, mdreport
    from docutracex.storage import CasePaths

    class P:
        results_dir = tmp_path
    big = {"items": [{"value": f"C:\\\\Windows\\\\System32\\\\lib{i}.dll", "n": i} for i in range(30000)]}
    (tmp_path / "iocs.json").write_text(_json.dumps(big), encoding="utf-8")
    monkeypatch.setattr(ai_tools, "_paths", lambda cid: P)
    md = mdreport._modules("x")
    assert "lib29999.dll" in md and "chars)" not in md and "truncated" not in md
    assert len(md) > 1_200_000
    # the chat keeps its caps; inside no_limits() they are gone
    s = "x" * 5000
    assert len(ai_tools._clip(s, 100)) < 200
    with ai_tools.no_limits():
        assert ai_tools._clip(s, 100) == s
    _ = CasePaths


def test_sections_are_served_one_by_one_and_cached(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The tab lists the sections at once and asks for each on its own; a section is cached until the case changes."""
    from fastapi.testclient import TestClient

    from docutracex import analyze, cases, mdreport
    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(ms.dotnet_bitmap_loader_exe(ms.dotnet_stealer_exe())), "gallery.exe",
                          cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    cid = m["analysis_id"]
    c = TestClient(create_app())
    lst = c.get(f"/api/cases/{cid}/mdreport/sections").json()["sections"]
    assert [x["id"] for x in lst] == [x[0] for x in mdreport.SECTIONS] and all("markdown" not in x for x in lst)
    assert {x["id"] for x in lst if x["heavy"]} == set(mdreport.HEAVY) == {"floss", "tools", "content", "codefiles", "modules"}
    a = c.get(f"/api/cases/{cid}/mdreport/section/iocs").json()
    assert a["markdown"].startswith("# IOCs") and a["cached"] is False and a["seconds"] >= 0
    assert c.get(f"/api/cases/{cid}/mdreport/section/iocs").json()["cached"] is True
    assert c.get(f"/api/cases/{cid}/mdreport/section/iocs?refresh=true").json()["cached"] is False
    # something under the case changed -> rebuilt
    (tmp_path / cid / "touch.txt").write_text("x")
    assert c.get(f"/api/cases/{cid}/mdreport/section/iocs").json()["cached"] is False
    assert c.get(f"/api/cases/{cid}/mdreport/section/nope").status_code == 404
    assert c.get("/api/cases/nope/mdreport/sections").status_code == 404
    # the plain .md leaves the raw-output sections out; ?all=true brings them
    light = c.get(f"/api/cases/{cid}/mdreport.md").text
    assert "# Raw module results" not in light and "# Findings" in light
    assert "# Raw module results" in c.get(f"/api/cases/{cid}/mdreport.md?all=true").text
    # a section that fails is reported in place and does not stop the rest
    monkeypatch.setattr(mdreport, "SECTIONS", [("boom", "Boom", lambda _c: 1 / 0), *mdreport.SECTIONS[:1]])
    boom = c.get(f"/api/cases/{cid}/mdreport/section/boom").json()
    assert "could not build this section" in boom["markdown"]
    assert c.get(f"/api/cases/{cid}/mdreport/section/{mdreport.SECTIONS[1][0]}").json()["markdown"].startswith("# ")



def test_floss_relevance_filter_is_linear_on_long_runs() -> None:
    """A long string of dashes, dots or base64-like characters must not freeze the export (it was quadratic)."""
    import time

    from docutracex import mdreport
    t0 = time.monotonic()
    for x in ("a-" * 200_000 + "!", "a1." * 200_000 + "!", "A" * 400_000 + "!"):
        mdreport._relevant(x)
    assert time.monotonic() - t0 < 2
    assert mdreport._relevant("http://c2.example/gate.php") and not mdreport._relevant("hello world")
    assert mdreport._relevant("QUJD" * 1000)                       # a long base64 line still counts
