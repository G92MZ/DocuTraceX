"""Tests for the YARA engine: store, compile, markable findings, API."""

from __future__ import annotations

import io
import time
import zipfile
from pathlib import Path

import pytest

pytest.importorskip("yara")

from fastapi.testclient import TestClient  # noqa: E402

from docutracex import yara_engine  # noqa: E402
from docutracex.app import create_app  # noqa: E402
from docutracex.config import settings  # noqa: E402
from docutracex.storage import CasePaths, read_json  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
has_samples = pytest.mark.skipif(not (SAMPLES / "excel/sample.xlsm").exists(),
                                 reason="samples not generated")

# id: gmzpt
RULE = ('rule Has_VBA { meta: description="VBA project present" severity="medium" '
        'strings: $v="vbaProject" condition: $v }')


@pytest.fixture()
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # tag: iOA1JtNL0m
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    monkeypatch.setattr(settings, "yara_dir", tmp_path / "yara")
    (tmp_path / "cases").mkdir()
    return tmp_path


@pytest.fixture()
def client(env) -> TestClient:
    return TestClient(create_app())


def _compile(client: TestClient) -> dict:
    lines = client.post("/api/yara/compile/stream").text.strip().splitlines()
    import json
    return json.loads(lines[-1])


def test_upload_does_not_compile_until_asked(client: TestClient) -> None:
    r = client.post("/api/yara/upload", files={"file": ("t.yar", RULE.encode())})
    assert r.status_code == 201 and "compile" not in r.json()
    listing = client.get("/api/yara").json()
    assert listing["compiled"] is False and listing["stale"] is True and not listing["rules"]
    done = _compile(client)
    assert done["done"] and done["rule_count"] == 1
    listing = client.get("/api/yara").json()
    assert listing["compiled"] and not listing["stale"]
    assert [(x["name"], x["description"]) for x in listing["rules"]] == [("Has_VBA", "VBA project present")]
    # Adding rules afterwards marks the cache stale until the next Recompile.
    client.post("/api/yara/upload", files={"file": ("u.yar", b'rule U { condition: true }')})
    assert client.get("/api/yara").json()["stale"] is True


def test_zip_archive_upload(client: TestClient) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.yar", RULE)
        z.writestr("b.yara", 'rule R2 { strings: $a="MZ" condition: $a }')
        z.writestr("ignore.txt", "not a rule")
    r = client.post("/api/yara/upload", files={"file": ("rules.zip", buf.getvalue())})
    assert r.json()["count"] == 2  # only the rule files


def test_register_server_path(client: TestClient, env: Path) -> None:
    rd = env / "ext_rules"
    rd.mkdir()
    (rd / "x.yar").write_text(RULE)
    (rd / "bad.yar").write_text("rule Broken { condition: nope }")
    r = client.post("/api/yara/path", json={"path": str(rd)})
    assert r.status_code == 200 and r.json()["rule_files"] == 2
    done = _compile(client)
    assert done["rule_count"] == 1 and len(done["errors"]) == 1
    assert client.get("/api/yara").json()["errors"][0]["path"].endswith("bad.yar")


def test_register_missing_path_404(client: TestClient) -> None:
    assert client.post("/api/yara/path", json={"path": "/does/not/exist"}).status_code == 404


def _wait_case(client: TestClient, cid: str) -> None:
    for _ in range(1200):  # real VBA: ViperMonkey emulation takes a few seconds
        if client.get(f"/api/cases/{cid}").json().get("state") in ("completed", "error"):
            return
        time.sleep(0.05)


def _run_yara(client: TestClient, cid: str) -> None:
    tid = client.post(f"/api/cases/{cid}/rerun", json={"module": "yara"}).json()["task"]["id"]
    for _ in range(200):
        t = next((x for x in client.get("/api/tasks").json()["tasks"] if x["id"] == tid), {})
        if t.get("state") in ("completed", "failed"):
            return
        time.sleep(0.05)


@has_samples
def test_yara_runs_automatically_and_hits_are_findings_only_once_marked(client: TestClient, env: Path) -> None:
    client.post("/api/yara/upload", files={"file": ("t.yar", RULE.encode())})
    _compile(client)
    with (SAMPLES / "excel/sample.xlsm").open("rb") as fh:
        cid = client.post("/api/cases", files={"file": ("sample.xlsm", fh.read())}).json()["analysis_id"]
    _wait_case(client, cid)
    comp = client.get(f"/api/cases/{cid}/components").json()
    ymod = comp["modules"]["yara"]                           # ran automatically
    assert ymod["match_count"] >= 1 and ymod.get("triage_only")
    # not a finding until marked: only in the YARA tab
    assert not [f for f in comp["findings"] if f["source"] == "yara"]
    yf = [f for f in comp["yara_findings"] if f["rule"] == "yara:Has_VBA"]
    assert yf and yf[0]["mark"]["state"] == "unreviewed"

    hit = ymod["scanned"][0]
    m = hit["matches"][0]
    assert m["finding_id"] in {f["id"] for f in comp["yara_findings"]}
    assert Path(hit["path"]).is_file()                       # local path of the target
    assert m["strings"][0]["text"] == "vbaProject"           # what matched, readable
    assert m["strings"][0]["data"] == b"vbaProject".hex()
    ctx = m["strings"][0]["context"]                         # bytes around the match
    raw = bytes.fromhex(ctx["data"])
    rel = m["strings"][0]["offset"] - ctx["start"]
    assert raw[rel:rel + 10] == b"vbaProject" and ctx["start"] % 16 == 0
    assert rel >= min(96, m["strings"][0]["offset"])         # six lines (96 bytes) before
    src = ymod["rules_info"][f"{m['namespace']}:Has_VBA"]
    assert src["source"].startswith("rule Has_VBA") and src["file"].endswith("t.yar")

    # Marked -> a finding (Findings tab); a True positive reaches the report.
    assert "yara:Has_VBA" not in client.get(f"/api/cases/{cid}/report").text
    client.put(f"/api/cases/{cid}/marks/{m['finding_id']}", json={"state": "true_positive"})
    comp = client.get(f"/api/cases/{cid}/components").json()
    assert any(f["rule"] == "yara:Has_VBA" and f["mark"]["state"] == "true_positive"
               for f in comp["findings"])
    assert "yara:Has_VBA" in client.get(f"/api/cases/{cid}/report").text

    # A full re-analysis scans again; same ids, so the mark is kept.
    client.post(f"/api/cases/{cid}/rerun", json={})
    time.sleep(0.2)
    _wait_case(client, cid)
    comp = client.get(f"/api/cases/{cid}/components").json()
    assert any(f["mark"]["state"] == "true_positive" for f in comp["findings"] if f["source"] == "yara")


@has_samples
def test_scan_without_compiled_rules_says_so(client: TestClient, env: Path) -> None:
    client.post("/api/yara/upload", files={"file": ("t.yar", RULE.encode())})
    with (SAMPLES / "excel/sample.xlsm").open("rb") as fh:
        cid = client.post("/api/cases", files={"file": ("sample.xlsm", fh.read())}).json()["analysis_id"]
    _wait_case(client, cid)
    _run_yara(client, cid)
    ymod = client.get(f"/api/cases/{cid}/components").json()["modules"]["yara"]
    assert "not compiled" in ymod["error"]


def test_enabled_persists_in_config(env: Path) -> None:
    yara_engine.add_upload("t.yar", RULE.encode())
    yara_engine.set_enabled(["Has_VBA"], True)
    assert "Has_VBA" in yara_engine.enabled_rules()
    yara_engine.set_enabled(["Has_VBA"], False)
    assert "Has_VBA" not in yara_engine.enabled_rules()


def test_compile_delegates_to_portable(client: TestClient, monkeypatch) -> None:
    """Compilation always runs on the portable (here: a child interpreter)."""
    import sys

    # gmzpt
    client.post("/api/yara/upload", files={"file": ("t.yar", RULE.encode())})
    monkeypatch.setattr(yara_engine, "_load_yara", lambda: (None, "no yara here"))
    calls = []

    def cmd(op):
        calls.append(op)
        return [sys.executable, "-m", "docutracex.yara_engine", op]

    monkeypatch.setattr(yara_engine, "_portable_cmd", cmd)
    assert _compile(client)["rule_count"] == 1 and set(calls) == {"stream"}
    listing = client.get("/api/yara").json()  # read from the cache the portable wrote
    assert [r["name"] for r in listing["rules"]] == ["Has_VBA"]


def test_no_yara_anywhere_reports_clear_error(client: TestClient, monkeypatch) -> None:
    monkeypatch.setattr(yara_engine, "_load_yara", lambda: (None, "yara-python not installed"))
    monkeypatch.setattr(yara_engine, "_portable_cmd", lambda op: None)
    assert "yara-python not installed" in _compile(client)["fatal"]


def test_rules_folder_is_not_mistaken_for_yara(tmp_path: Path) -> None:
    """Without yara-python (-S hides site-packages) 'import yara' resolves to a
    bare yara/ folder; that must be reported as not installed."""
    import subprocess
    import sys

    (tmp_path / "yara").mkdir()
    root = Path(__file__).resolve().parent.parent
    code = (f"import sys; sys.path.insert(0, {str(root)!r}); "
            "from docutracex.yara_engine import _load_yara; m, why = _load_yara(); "
            "print(m is None, why)")
    out = subprocess.run([sys.executable, "-S", "-c", code], cwd=tmp_path,
                         capture_output=True, text=True, check=True).stdout
    assert out.startswith("True") and "resolved to the folder" in out





def test_rule_source_extraction(tmp_path: Path) -> None:
    text = (
        'import "pe"\n// rule Fake { }\n'
        'rule A : t { meta: d="}{" strings: $h = { 4D 5A [2-4] ( 90 | 91 ) } '
        '$r = /ab\\/c{2}}/ condition: $h and $r }\n'
        'private rule B { condition: pe.sections[0].name matches /\\.te{1}xt/ }\n'
        'rule C { condition: true }\n'
    )
    f = tmp_path / "r.yar"
    f.write_text(text)
    assert yara_engine.rule_source(f, "A").endswith("condition: $h and $r }")
    assert yara_engine.rule_source(f, "B").startswith("private rule B")
    assert yara_engine.rule_source(f, "B").endswith("/\\.te{1}xt/ }")
    assert yara_engine.rule_source(f, "C") == "rule C { condition: true }"
    assert yara_engine.rule_source(f, "Fake") == ""


def test_any_other_file_gets_yara_marks_and_report(client: TestClient, env: Path) -> None:
    """A file no parser covers (here a PE-looking .exe) is still a full case."""
    client.post("/api/yara/upload", files={"file": ("pe.yar", (
        'rule Fake_Dropper { meta: description="dropper string" strings: $s="DropperMarker" '
        'condition: uint16(0) == 0x5A4D and $s }').encode())})
    _compile(client)
    exe = b"MZ\x90\x00" + b"\x00" * 60 + b"This program cannot be run in DOS mode. DropperMarker"
    cid = client.post("/api/cases", files={"file": ("payload.exe", exe)}).json()["analysis_id"]
    _wait_case(client, cid)
    comp = client.get(f"/api/cases/{cid}/components").json()
    f = comp["modules"]["file"]
    assert f["filename"] == "payload.exe" and f["size_bytes"] == len(exe) and f["hashes"]["sha256"]
    assert "javascript" not in comp["modules"]

    comp = client.get(f"/api/cases/{cid}/components").json()      # YARA ran on its own
    yf = [x for x in comp["yara_findings"] if x["source"] == "yara"]
    assert yf and yf[0]["rule"] == "yara:Fake_Dropper"
    client.put(f"/api/cases/{cid}/marks/{yf[0]['id']}", json={"state": "true_positive"})
    assert "yara:Fake_Dropper" in client.get(f"/api/cases/{cid}/report").text


def test_yara_scans_nested_and_decoded_stages(client: TestClient, env: Path) -> None:
    """Every analysed object is scanned: here a PE that only exists as a hex
    literal inside a PowerShell script (a decoded stage)."""
    client.post("/api/yara/upload", files={"file": ("st.yar", (
        'rule Stage_PE { strings: $s="InertStageMarker" condition: uint16(0) == 0x5A4D and $s }').encode())})
    _compile(client)
    pe = b"MZ" + bytes(range(64)) + b"This program cannot be run in DOS mode. InertStageMarker"
    ps = f"function H($h) {{ $h }}\r\n$img = H '{pe.hex()}'\r\n".encode()
    cid = client.post("/api/cases", files={"file": ("loader.ps1", ps)}).json()["analysis_id"]
    _wait_case(client, cid)
    comp = client.get(f"/api/cases/{cid}/components").json()
    hits = [s for s in comp["modules"]["yara"]["scanned"] if s.get("matches")]
    assert any("stages" in (s.get("stored_path") or s.get("file") or "") for s in hits)
    assert not [f for f in comp["findings"] if f["source"] == "yara"]


def test_yara_reaches_extracted_objects(client: TestClient, env: Path) -> None:
    """YARA runs over every object of the case, not only the original: a rule that can
    only match the decompressed child of an archive still hits (and files_scanned counts all)."""
    import io
    import zipfile
    client.post("/api/yara/upload", files={"file": ("c.yar", b'rule Child_Only { strings: $m="FACTURA_CHILD_MARKER_0187" '
                                                             b'condition: $m }')})
    _compile(client)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("factura.txt", ("FACTURA_CHILD_MARKER_0187 " * 200).encode())
    assert b"FACTURA_CHILD_MARKER_0187" not in buf.getvalue()
    cid = client.post("/api/cases", files={"file": ("factura.zip", buf.getvalue())}).json()["analysis_id"]
    _wait_case(client, cid)
    ymod = client.get(f"/api/cases/{cid}/components").json()["modules"]["yara"]
    assert ymod["files_scanned"] >= 2
    assert [h["file"] for h in ymod["scanned"]] and all(h["file"] != "original" for h in ymod["scanned"])


def _rules_tree(root: Path) -> Path:
    """A collection as they come: loose rules, an index that includes them, the cloned repository, a quarantine."""
    pe = 'rule PE_File\n{\n    strings:\n        $a = "MZ"\n    condition:\n        $a at 0\n}\n'
    files = {
        "rules/01_pe.yar": "/*\n  from a repository\n*/\n" + pe,
        "rules/02_type.yar": 'import "pe"\nrule Type_A { condition: true }\n\n// another\nrule Type_B { condition: false }\n',
        "rules/03_other.yar": 'rule PE_File { condition: uint16(0) == 0x5A4D }\n',           # same name, another rule
        "rules/_quarantine/bad.yar": "rule Broken { condition: nope }\n",
        "custom/type.yar": 'rule Type_A { condition: true }\nrule Type_B { condition: false }\n',
        "temp/repo/PE.rule": pe.replace("\n", "\r\n").replace("    ", "\t"),
        "index/repo.yar": 'include "../rules/01_pe.yar"\n',
        "index.yar": '// everything\ninclude "./index/repo.yar"\ninclude "./rules/02_type.yar"\n',
    }
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, newline="")
    return root


def test_a_collection_with_its_index_and_its_copies_is_loaded_once(client: TestClient, env: Path) -> None:
    root = _rules_tree(env / "collection")
    assert client.post("/api/yara/path", json={"path": str(root)}).json()["rule_files"] == 7      # not the quarantine
    done = _compile(client)
    assert done["errors"] == [] and done["rule_count"] == 4 and done["repeated"] == 4
    got = client.get("/api/yara").json()
    left = sorted(Path(p).relative_to(root).as_posix() for p in got["repeated_files"])
    assert left == ["index.yar", "index/repo.yar", "rules/02_type.yar", "temp/repo/PE.rule"]
    compiled, _report = yara_engine.compile_rules()
    f = env / "x.exe"
    f.write_bytes(b"MZ" + bytes(64))
    hits = yara_engine.scan_path(compiled, f, set())
    assert sorted(m["rule"] for m in hits) == ["PE_File", "PE_File", "Type_A"]                     # two different PE_File
    assert {m["namespace"] for m in hits} == {"01_pe", "03_other", "type"}


@pytest.mark.parametrize("second, again", [
    ('rule A { strings: $u = "http://a.example/1" condition: $u }', True),
    ('rule A { strings: $u = "http://a.example/2" condition: $u }', False),
    ('rule A { strings: $u = "http://a.example/1" // c\n condition: $u }', False),
    ('private rule A { strings: $u = "http://a.example/1" condition: $u }', False),
    ('rule A { strings: $u = "http://a.example/1" condition: $u }\nrule B { condition: true }', False),
])
def test_only_the_same_rule_is_a_repeated_one(tmp_path: Path, second: str, again: bool) -> None:
    a, b = tmp_path / "a.yar", tmp_path / "b.yar"
    a.write_text('rule A { strings: $u = "http://a.example/1" condition: $u }')
    b.write_text(second)
    r = yara_engine._Rules()
    r.add(a)
    assert r.repeated(b) is again


def test_a_global_rule_keeps_its_file(tmp_path: Path) -> None:
    """It decides over the rules of its own file: the same rules, apart in others, are not the same thing."""
    for name, text in (("g", "global rule G { condition: filesize < 10 }"), ("a", "rule A { condition: true }"),
                       ("both", "global rule G { condition: filesize < 10 }\nrule A { condition: true }"),
                       ("copy", "global rule G { condition: filesize < 10 }\nrule A { condition: true }")):
        (tmp_path / f"{name}.yar").write_text(text)
    r = yara_engine._Rules()
    r.add(tmp_path / "g.yar")
    r.add(tmp_path / "a.yar")
    assert not r.repeated(tmp_path / "both.yar")
    r.add(tmp_path / "both.yar")
    assert r.repeated(tmp_path / "copy.yar")


def test_an_index_is_loaded_when_what_it_includes_does_not_compile_alone(client: TestClient, env: Path) -> None:
    d = env / "needs"
    d.mkdir()
    (d / "a.yar").write_text("private rule Base { condition: true }")
    (d / "b.yar").write_text("rule Uses { condition: Base }")
    (d / "index.yar").write_text('include "a.yar"\ninclude "b.yar"\n')
    client.post("/api/yara/path", json={"path": str(d)})
    _compile(client)
    assert "Uses" in {r["name"] for r in client.get("/api/yara").json()["rules"]}


def test_the_mcp_lists_the_file_of_each_rule_and_the_repeated_names(client: TestClient, env: Path) -> None:
    from docutracex import ai_tools
    client.post("/api/yara/path", json={"path": str(_rules_tree(env / "collection"))})
    (env / "collection/rules/bad.yar").write_text("rule Broken { condition: nope }")
    _compile(client)
    with ai_tools.paged():
        r = ai_tools.list_yara_rules()
        assert {Path(x["rule_file"]).name for x in r["rules"] if x["name"] == "PE_File"} == {"01_pe.yar", "03_other.yar"}
        assert all(x["namespace"] and x["rule_file"] for x in r["rules"])
        assert len(r["compile_errors"]) == r["compile_error_count"] == 1 and r["repeated_files_not_loaded"] == 4
        later = ai_tools.list_yara_rules(offset=2)
        assert "compile_errors" not in later and later["compile_error_count"] == 1 and later["returned"] == r["total"] - 2
        d = ai_tools.list_yara_rules(duplicates_only=True)
    assert d["names_in_several_files"] == d["total"] == 1 and "rules" not in d
    assert d["duplicates"][0]["name"] == "PE_File" and len(d["duplicates"][0]["files"]) == 2


def test_a_scan_of_some_files_keeps_the_others_apart(client: TestClient, env: Path) -> None:
    """Each file has its own entry, the ones without matches are named, and scanning one again replaces only its own."""
    rules = 'rule Url { strings: $a="factura.example" condition: $a } rule Ps { strings: $a="WindowStyle" condition: $a }'
    client.post("/api/yara/upload", files={"file": ("t.yar", rules.encode())})
    _compile(client)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "http://factura.example/a -WindowStyle hidden")
        z.writestr("b.txt", "http://factura.example/b")
        z.writestr("c.txt", "nada")
    cid = client.post("/api/cases", files={"file": ("cuatro.zip", buf.getvalue())}).json()["analysis_id"]
    _wait_case(client, cid)
    _run_yara(client, cid)

    def result() -> dict:
        return read_json(CasePaths(cid).subresult("yara"))
    y = result()
    hits = {s["file"].split("/")[-1]: sorted(m["rule"] for m in s["matches"]) for s in y["scanned"]}
    assert hits["a.txt"] == ["Ps", "Url"] and hits["b.txt"] == ["Url"]
    assert "c.txt" in {c["file"].split("/")[-1] for c in y["clean"]}
    assert y["files_scanned"] == len(y["scanned"]) + len(y["clean"])

    b = next(s["file"] for s in y["scanned"] if s["file"].endswith("b.txt"))
    for only in (b, "original"):
        r = client.post(f"/api/cases/{cid}/rerun", json={"module": "yara", "objects": [only]})
        assert r.status_code < 300, r.text
        for _ in range(200):
            t = next((x for x in client.get("/api/tasks").json()["tasks"] if x["id"] == r.json()["task"]["id"]), {})
            if t.get("state") in ("completed", "failed"):
                break
            time.sleep(0.05)
        new = result()
        assert new["selection"] == [only]
        assert sorted(s["file"] for s in new["scanned"]) == sorted(s["file"] for s in y["scanned"])
        assert sorted(c["file"] for c in new["clean"]) == sorted(c["file"] for c in y["clean"])
        assert (new["files_scanned"], new["match_count"]) == (y["files_scanned"], y["match_count"])
        assert set(new["rules_info"]) == set(y["rules_info"])

    # the page groups them by the files of the case: what came out of one (the copy of its script) is a part of it
    groups = client.get(f"/api/cases/{cid}/components").json()["modules"]["yara"]["groups"]
    assert {g["name"] for g in groups.values()} == {"", "a.txt", "b.txt", "c.txt"}
    assert groups["original"]["id"] == "original" and groups[b]["id"] == b


def test_every_object_is_grouped_under_its_file() -> None:
    from docutracex.objects import file_groups
    sha = "6ce79bc758fe" + "0" * 52
    tree = [{"filename": "a.ps1", "stored_path": "extracted/archive/a.ps1", "sha256": sha,
             "code": {"powershell": {"items": [{"code_file": "extracted/code/powershell/nested/x.ps1"}]}},
             "children": [{"filename": "stage.ps1", "stored_path": "extracted/nested/stages/6ce79bc758fe/stage.ps1", "children": [
                 {"filename": "deep.exe", "stored_path": "extracted/nested/deep.exe"}]}]},
            {"filename": "b.exe", "stored_path": "extracted/archive/b.exe"}]
    mods = {"nested": {"tree": tree}, "powershell": {"scripts": [
        {"location": "nested:a.ps1 › stage.ps1", "code_file": "extracted/code/powershell/02.ps1"},
        {"location": "file:mail body", "code_file": "extracted/code/powershell/03.ps1"}]}}
    g = file_groups(mods, ["original", "extracted/archive/a.ps1", "extracted/code/powershell/nested/x.ps1", "extracted/nested/deep.exe",
                           "extracted/code/powershell/02.ps1", "extracted/code/powershell/03.ps1", "extracted/archive/b.exe",
                           "extracted/unpacked/6ce79bc758fe/upx/a.exe"])
    a = "extracted/archive/a.ps1"
    assert [(x["id"], x["part"]) for x in g.values()] == [
        ("original", ""), (a, ""), (a, ""), (a, "stage.ps1 › deep.exe"), (a, "stage.ps1"), ("original", ""),
        ("extracted/archive/b.exe", ""), (a, "")]
    assert file_groups({}, ["original", "extracted/x"])["extracted/x"]["id"] == "original"
