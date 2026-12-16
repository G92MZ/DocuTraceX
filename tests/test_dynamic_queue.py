"""Dynamic runs as Tasks: upload from the Dynamic tab, one run at a time, Stop keeps the result."""

from __future__ import annotations

import io
import json
import threading
import time
import zipfile

import pytest
from fastapi.testclient import TestClient

from docutracex.app import create_app
from docutracex.config import settings
from docutracex.dynamic import queue
from docutracex.tasks import manager

SC = b"\x31\xc0\xc3"  # xor eax,eax ; ret — inert


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    c = TestClient(create_app())
    assert c.post("/api/dynamic/upload", files={"file": ("x.bin", SC)}).status_code == 409   # off by default
    assert c.put("/api/dynamic/enabled", json={"on": True}).json() == {"enabled": True}
    return c


def _wait(tid, states=("completed", "failed", "cancelled")):
    for _ in range(200):
        t = manager.get(tid)
        if t["state"] in states:
            return t
        time.sleep(0.05)
    raise AssertionError(manager.get(tid))


def _fake(gate: threading.Event | None = None, calls: list | None = None):
    def execute(data, name, *, timeout, arch, cancel, on_progress):
        (calls if calls is not None else []).append(name)
        on_progress({"elapsed": 75, "phase": "running", "calls": 1234, "instructions": 99, "last": "kernel32.WriteFile"})
        while gate is not None and not gate.is_set() and not cancel.is_set():
            time.sleep(0.02)
        return {"state": "stopped" if cancel.is_set() else "done", "kind": "shellcode", "distro": "dtx-run-x",
                "image": {"sha256": "ab"}, "error": "", "stderr": "", "log": [],
                "result": {"tool": "speakeasy", "report": {"runs": [{"events": [{"api_name": "kernel32.WriteFile"}]}]},
                           "dropped_zip_b64": "UEs=", "elapsed": 1.0, "stopped": cancel.is_set()}}
    return execute


def test_upload_marks_case_and_queues_the_run(client, monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(queue.runs, "execute", _fake(calls=calls))
    monkeypatch.setattr(queue, "start", lambda a, r, t, arch=None, execute=None, _s=queue.start, **kw: _s(a, r, t, arch, _fake(calls=calls), **kw))
    r = client.post("/api/dynamic/upload", data={"static": "false", "minutes": "5"},
                    files={"file": ("factura-2026-0187.bin", SC)})
    assert r.status_code == 200, r.text
    (case,) = r.json()["cases"]
    assert case["origin"] == "dynamic" and case["task"]["type"] == "dynamic"
    t = _wait(case["task"]["id"])
    assert t["state"] == "completed" and "done: speakeasy" in t["steps"][0]["note"]
    (run,) = client.get(f"/api/dynamic/runs/{case['analysis_id']}").json()["runs"]
    assert run["state"] == "done" and run["tool"] == "speakeasy" and run["dropped_zip"] == "dropped.zip"
    root = settings.cases_dir / case["analysis_id"] / "dynamic" / run["run_id"]
    assert (root / "dropped.zip").read_bytes() == b"PK" and "dropped_zip_b64" not in (root / "run.json").read_text()


def test_unwrap_upload_one_case_per_sample(client, monkeypatch) -> None:
    monkeypatch.setattr(queue, "start", lambda a, r, t, arch=None, execute=None, _s=queue.start, **kw: _s(a, r, t, arch, _fake(), **kw))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.bin", SC)
        z.writestr("b.bin", SC + b"\x90")
    r = client.post("/api/dynamic/upload", data={"unwrap": "true", "static": "false"},
                    files={"file": ("muestras.zip", buf.getvalue())})
    cases = r.json()["cases"]
    assert sorted(c["original"]["filename"] for c in cases) == ["a.bin", "b.bin"]
    assert all(c["origin"] == "dynamic" and c["unwrapped_from"]["archive"] == "muestras.zip" for c in cases)
    for c in cases:
        _wait(c["task"]["id"])


def test_unwrap_takes_a_file_that_is_not_an_archive_as_the_sample(client, monkeypatch) -> None:
    monkeypatch.setattr(queue, "start", lambda a, r, t, arch=None, execute=None, _s=queue.start, **kw: _s(a, r, t, arch, _fake(), **kw))
    r = client.post("/api/dynamic/upload", data={"unwrap": "true", "static": "false"},
                    files={"file": ("factura_wait.exe", b"MZ" + SC)})
    assert r.status_code == 200, r.text
    (case,) = r.json()["cases"]
    assert case["original"]["filename"] == "factura_wait.exe" and not case.get("unwrapped_from")
    _wait(case["task"]["id"])
    r = client.post("/api/dynamic/upload", data={"unwrap": "true", "together": "true", "static": "false"},
                    files={"file": ("factura_wait.exe", b"MZ" + SC)})
    assert r.status_code == 400 and "two or more files" in r.json()["detail"]


def test_unwrap_auto_opens_only_archives_of_samples(client, monkeypatch) -> None:
    """unwrap=auto: a password-protected archive is opened; a plain ZIP, a .jar or a file is run as it is."""
    import pyzipper
    monkeypatch.setattr(queue, "start", lambda a, r, t, arch=None, execute=None, _s=queue.start, **kw: _s(a, r, t, arch, _fake(), **kw))
    enc = io.BytesIO()
    with pyzipper.AESZipFile(enc, "w", encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"infected")
        z.writestr("a.bin", SC)
        z.writestr("b.bin", SC + b"\x90")
    plain, jar = io.BytesIO(), io.BytesIO()
    with zipfile.ZipFile(plain, "w") as z:
        z.writestr("factura.lnk", b"L\0\0\0")
        z.writestr("factlib.dll", b"MZ")
    with zipfile.ZipFile(jar, "w") as z:
        z.writestr("META-INF/MANIFEST.MF", "Main-Class: FacturaLoader\n")
        z.writestr("FacturaLoader.class", b"\xca\xfe\xba\xbe")
    for name, data, n, opened in (("muestras.zip", enc.getvalue(), 2, True), ("factura.zip", plain.getvalue(), 1, False),
                                  ("factura.jar", jar.getvalue(), 1, False), ("factura_wait.exe", b"MZ" + SC, 1, False)):
        r = client.post("/api/dynamic/upload", data={"unwrap": "auto", "password": "infected", "static": "false"},
                        files={"file": (name, data)})
        assert r.status_code == 200, r.text
        body = r.json()
        assert len(body["cases"]) == n and body["unwrapped"] is opened and body["why"], (name, body)
        if not opened:
            assert body["cases"][0]["original"]["filename"] == name
        for c in body["cases"]:
            _wait(c["task"]["id"])


def test_one_at_a_time_live_counter_and_stop(client, monkeypatch) -> None:
    gate = threading.Event()
    r = client.post("/api/cases", files={"file": ("factura.bin", SC)}).json()
    aid, rel = r["analysis_id"], r["original"]["stored_path"]
    first = queue.start(aid, rel, 300, execute=_fake(gate))
    second = queue.start(aid, rel, 300, execute=_fake(gate))
    for _ in range(100):
        if "API calls" in (manager.get(first.id)["steps"][0].get("detail") or ""):
            break
        time.sleep(0.05)
    assert manager.get(first.id)["steps"][0]["detail"] == "1:15 · running · 1,234 API calls · 99 instructions · last: kernel32.WriteFile"
    assert manager.get(second.id)["state"] == "queued"
    manager.cancel(first.id)                       # Stop
    t = _wait(first.id)
    assert t["state"] == "cancelled"
    runs = json.loads(next((settings.cases_dir / aid / "dynamic").glob(f"{first.id}/run.json")).read_text())
    assert runs["state"] == "stopped" and runs["result"]["report"]["runs"][0]["events"]
    gate.set()
    assert _wait(second.id)["state"] == "completed"


def test_run_rejects_paths_outside_the_case(client) -> None:
    r = client.post("/api/cases", files={"file": ("factura.bin", SC)}).json()
    bad = client.post("/api/dynamic/runs", json={"analysis_id": r["analysis_id"], "path": "../../etc/passwd"})
    assert bad.status_code == 400


def test_run_in_a_chosen_image(client, monkeypatch, tmp_path) -> None:
    import hashlib

    from docutracex.dynamic import images
    images.set_images_dir(str(tmp_path / "imgs"))
    for name, created in (("zeta-box", "2026-12-01T10:00:00Z"), ("alpha-box", "2026-12-02T10:00:00Z")):
        tar = tmp_path / "imgs" / f"{name}-1.tar"
        tar.write_bytes(name.encode())
        tar.with_suffix(".json").write_text(json.dumps({"distro": name, "file": tar.name, "path": str(tar),
                                                        "sha256": hashlib.sha256(name.encode()).hexdigest(), "created": created}))
    assert [i["distro"] for i in images.images()] == ["alpha-box", "zeta-box"]       # newest first, not by name
    seen = {}

    def execute(data, name, *, timeout, arch, cancel, on_progress, image=None):
        seen["image"] = image
        return _fake()(data, name, timeout=timeout, arch=arch, cancel=cancel, on_progress=on_progress)
    r = client.post("/api/cases", files={"file": ("factura.bin", SC)}).json()
    zeta = hashlib.sha256(b"zeta-box").hexdigest()
    t = queue.start(r["analysis_id"], r["original"]["stored_path"], 300, execute=execute, image=zeta)
    _wait(t.id)
    assert seen["image"]["distro"] == "zeta-box"
    bad = client.post("/api/dynamic/runs", json={"analysis_id": r["analysis_id"], "image": "00" * 32})
    assert bad.status_code == 400 and "not available" in bad.json()["detail"]


def test_a_run_without_result_ends_with_its_reason(client, monkeypatch) -> None:
    """not_supported (an ISO that could not be opened, a file Dynamic does not run): result is None — the task
    ends with the run's reason, not with "'NoneType' object has no attribute 'get'"."""
    def nothing(data, name, *, timeout, arch, cancel, on_progress):
        return {"state": "not_supported", "kind": "container", "distro": "", "image": None, "result": None,
                "error": "factura.iso: could not be opened", "stderr": "", "log": [], "warnings": []}
    monkeypatch.setattr(queue, "start", lambda a, r, t, arch=None, execute=None, _s=queue.start, **kw: _s(a, r, t, arch, nothing, **kw))
    r = client.post("/api/dynamic/upload", data={"unwrap": "auto", "static": "false"},
                    files={"file": ("factura.iso", b"CD001 factura")})
    (case,) = r.json()["cases"]
    t = _wait(case["task"]["id"])
    assert t["state"] == "completed", t
    assert "could not be opened" in t["steps"][0]["note"]
