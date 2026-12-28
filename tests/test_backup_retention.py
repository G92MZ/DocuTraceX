"""Backup / restore of the configuration, and old cases deleted when the admin asks for it."""

from __future__ import annotations

import io
import json
import os
import time
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from docutracex import appsettings, audit, backup, retention, secretstore, users

H = {"X-DTX": "1"}
PW, BOX = "Adm1n-pass-77", "otra clave larga 9"


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DOCUTRACEX_TEST_NO_AUTH", "0")
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    users._failures.clear()
    from docutracex.app import create_app
    with TestClient(create_app()) as c:
        assert c.post("/api/auth/setup", json={"password": PW, "code": users.setup_code()}, headers=H).status_code == 200
        yield c


def _make(c: TestClient) -> bytes:
    r = c.post("/api/settings/backup", json={"current": PW, "password": BOX}, headers=H)
    if r.status_code == 400 and "cryptography" in r.text:
        pytest.skip("no Python with cryptography")
    assert r.status_code == 200, r.text
    return r.content


def _restore(c: TestClient, box: bytes, password: str = BOX, current: str = PW):
    return c.post("/api/settings/restore", files={"file": ("b.dtxbackup", box)}, data={"password": password, "current": current}, headers=H)


def test_backup_and_restore(client: TestClient) -> None:
    root = appsettings.config_dir()
    appsettings.set_abusech_key("clave-de-prueba-1")
    (root / "tls").mkdir()
    (root / "tls" / "ca.key").write_text("CA KEY")
    (root / "other.txt").write_text("not of the app")
    box = _make(client)
    assert b"clave-de-prueba" not in box and b"admin" not in box and b"CA KEY" not in box
    client.post("/api/users", json={"username": "nuevo", "password": "Nuev0-pass-99"}, headers=H)
    appsettings.set_abusech_key("otra")
    (root / "tls" / "server.key").write_text("of the other certificate")
    assert _restore(client, box, "equivocada-123").status_code == 400
    assert _restore(client, box[:-1] + bytes([box[-1] ^ 1])).status_code == 400
    assert _restore(client, b"DTXBK1" + b"x" * 90).status_code == 400
    assert _restore(client, box, current="mala").status_code == 400
    assert "nuevo" in users._users() and appsettings.abusech_key() == "otra"             # nothing touched so far
    r = _restore(client, box)
    assert r.status_code == 200, r.text
    assert "nuevo" not in users._users() and appsettings.abusech_key() == "clave-de-prueba-1"
    assert (root / "tls" / "ca.key").read_text() == "CA KEY" and not (root / "tls" / "server.key").exists()
    aside = root / r.json()["previous"]
    assert "nuevo" in (aside / "users.json").read_text() and (aside / "tls" / "server.key").is_file()
    assert client.get("/api/cases").status_code == 401                                   # everybody out
    r = client.post("/api/auth/login", json={"username": "admin", "password": PW}, headers=H)
    assert r.status_code == 200
    acts = [e["action"] for e in client.get("/api/audit").json()["entries"]]
    assert "restored the configuration from a backup" in acts


def test_backup_needs_the_password_and_the_admin(client: TestClient) -> None:
    for current, password in (("mala", BOX), (PW, "corta")):
        r = client.post("/api/settings/backup", json={"current": current, "password": password}, headers=H)
        assert r.status_code == 400
    client.post("/api/users", json={"username": "ana", "password": "Ana-pass-2026"}, headers=H)
    c = TestClient(client.app)
    assert c.post("/api/auth/login", json={"username": "ana", "password": "Ana-pass-2026"}, headers=H).status_code == 200
    assert c.post("/api/settings/backup", json={"current": "Ana-pass-2026", "password": BOX}, headers=H).status_code == 403
    assert _restore(c, b"x", current="Ana-pass-2026").status_code == 403
    assert c.put("/api/settings/retention", json={"days": 1}, headers=H).status_code == 403


def test_restore_writes_only_its_files(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("backup.json", "{}")
        z.writestr("users.json", json.dumps({"users": users._users()}))
        for n in ("../out.yml", "rules/../../out.yml", "rules/a:b.yml", "/abs.yml", "sessions.json", "rules/x.py"):
            z.writestr(n, "x")
        z.writestr("rules/email/mine.yml", "ok: 1")
    monkeypatch.setattr(backup, "_box", lambda _w, _p, d: d)
    root = appsettings.config_dir()
    assert backup.restore(buf.getvalue(), BOX)["files"] == 2
    assert (root / "rules" / "email" / "mine.yml").is_file()
    assert not list(root.parent.rglob("out.yml")) and not list(root.rglob("x.py")) and not (root / "abs.yml").exists()
    with pytest.raises(backup.BackupError):                                              # nobody could sign in
        b2 = io.BytesIO()
        with zipfile.ZipFile(b2, "w") as z:
            z.writestr("backup.json", "{}")
            z.writestr("users.json", '{"users": {}}')
        backup.restore(b2.getvalue(), BOX)
    assert users.ADMIN in users._users()


def test_keys_are_encrypted_in_the_file(client: TestClient) -> None:
    p = appsettings.settings_path()
    p.write_text(json.dumps({"abusech": {"auth_key": "de-antes-123"}, "reputation": {"vt_key": "vt-antes"}}))
    appsettings.encrypt_stored()
    assert appsettings.abusech_key() == "de-antes-123"
    if os.name == "nt":
        assert "de-antes-123" not in p.read_text() and "vt-antes" not in p.read_text()
    assert appsettings.map_protected({"abusech": {"auth_key": "k"}, "network": None}, str.upper)["abusech"]["auth_key"] == "K"
    assert secretstore.reveal("in clear") == "in clear"


def _case(base: Path, name: str, days_old: float) -> Path:
    d = base / name
    (d / "results").mkdir(parents=True)
    (d / "original").mkdir()
    orig = d / "original" / "x.bin"
    orig.write_bytes(b"x")
    orig.chmod(0o444)
    for f in (d / "case.json", d / "results" / "marks.json"):
        f.write_text("{}")
        t = time.time() - days_old * 86400
        os.utime(f, (t, t))
    return d


def test_old_cases(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex.config import settings
    base = settings.cases_dir
    old, new, marked, busy = (_case(base, n, d) for n, d in (("old", 40), ("new", 5), ("marked", 40), ("busy", 40)))
    os.utime(marked / "results" / "marks.json")                                          # somebody marked it today
    (base / "not-a-case").mkdir()
    assert retention.run_once() == [] and old.exists()                                   # off by default
    assert client.get("/api/settings/retention?days=30").json() == {"days": 0, "old_now": 2}
    for bad in (-1, "x", None, 99999):
        assert client.put("/api/settings/retention", json={"days": bad}, headers=H).status_code == 400
    assert client.put("/api/settings/retention", json={"days": 30}, headers=H).json() == {"days": 30}
    monkeypatch.setattr(retention, "_busy", lambda: {"busy"})
    assert retention.run_once() == ["old"]
    assert not old.exists() and new.exists() and marked.exists() and busy.exists() and (base / "not-a-case").exists()
    assert any(e["action"] == "deleted an old case" for e in audit.read())
    with pytest.raises(ValueError):
        retention.delete_case(base)


def _real_case(c: TestClient, name: str) -> str:
    from docutracex import cases
    from docutracex.config import settings
    return cases.create_case(io.BytesIO(b"Factura 2026-0187"), name, cases_dir=settings.cases_dir)["analysis_id"]


def test_an_admin_deletes_a_case(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex.config import settings
    a, b = _real_case(client, "uno.txt"), _real_case(client, "dos.txt")
    base = settings.cases_dir
    monkeypatch.setattr(retention, "_busy", lambda: {b})
    r = client.delete(f"/api/cases/{b}", headers=H)
    assert r.status_code == 409 and "Tasks" in r.json()["detail"] and (base / b).is_dir()
    assert client.delete(f"/api/cases/{a}").status_code == 403                             # not from the page
    assert client.delete(f"/api/cases/{a}", headers=H).json() == {"deleted": a}
    assert [p.name for p in base.iterdir()] == [b]
    assert [x["analysis_id"] for x in client.get("/api/cases").json()] == [b]
    done = next(e for e in audit.read() if e["action"] == "deleted the case" and e["status"] == 200)
    assert done["case"] == a and done["user"] == "admin" and done["detail"] == "uno.txt"
    outside = base.parent / "config"
    for bad in (a, "nope-000000", "..", "%2e%2e", "..%2fconfig", "%5c..%5cconfig"):
        assert client.delete(f"/api/cases/{bad}", headers=H).status_code in (404, 405), bad
    assert outside.is_dir() and (base / b).is_dir()


def test_only_admins_delete_cases(client: TestClient) -> None:
    from docutracex.config import settings
    a = _real_case(client, "uno.txt")
    for name, role in (("ana", "user"), ("eva", "admin")):
        assert client.post("/api/users", json={"username": name, "password": PW, "role": role}, headers=H).status_code < 300
    client.post("/api/auth/logout", headers=H)
    assert client.delete(f"/api/cases/{a}", headers=H).status_code == 401
    assert client.post("/api/auth/login", json={"username": "ana", "password": PW}, headers=H).status_code == 200
    for path in (a, a + "/", a + "//"):
        r = client.delete(f"/api/cases/{path}", headers=H)
        assert r.status_code == 403 and "admin" in r.json()["detail"], path
    assert (settings.cases_dir / a).is_dir()
    assert any(e["user"] == "ana" and e["status"] == 403 and "deleted the case" in e["action"] for e in audit.read())
    client.post("/api/auth/logout", headers=H)
    assert client.post("/api/auth/login", json={"username": "eva", "password": PW}, headers=H).status_code == 200
    assert client.delete(f"/api/cases/{a}", headers=H).status_code == 200 and not (settings.cases_dir / a).exists()


def test_a_case_in_use_is_left_whole(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    """Windows does not rename a folder with a file open; and what cannot be removed after the rename goes later."""
    from docutracex.config import settings
    a = _real_case(client, "uno.txt")
    base = settings.cases_dir
    before = sorted(p.name for p in (base / a).rglob("*"))
    if os.name == "nt":
        with next((base / a / "original").iterdir()).open("rb"):
            r = client.delete(f"/api/cases/{a}", headers=H)
    else:
        with monkeypatch.context() as m:
            m.setattr(retention.os, "rename", lambda *_a: (_ for _ in ()).throw(PermissionError("in use")))
            r = client.delete(f"/api/cases/{a}", headers=H)
    assert r.status_code == 409 and "Nothing was deleted" in r.json()["detail"]
    assert sorted(p.name for p in (base / a).rglob("*")) == before
    with monkeypatch.context() as m:
        m.setattr(retention, "_remove", lambda _p: (_ for _ in ()).throw(PermissionError("in use")))
        assert client.delete(f"/api/cases/{a}", headers=H).status_code == 200
        assert client.get("/api/cases").json() == [] and [p.name for p in base.iterdir()] == [f".deleted-{a}"]
        assert retention.old_cases(1, time.time() + 9e6) == []
    retention.clean()
    assert list(base.iterdir()) == []
