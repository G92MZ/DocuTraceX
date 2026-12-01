"""New analysis → Unwrap: every file a password-protected archive carries becomes its own case
(archives inside it opened too), as if it had been uploaded on its own."""

from __future__ import annotations

import io
from pathlib import Path

import pytest


def _zip(files: dict[str, bytes], password: str | None) -> bytes:
    import pyzipper
    buf = io.BytesIO()
    kw = {"encryption": pyzipper.WZ_AES} if password else {}
    with pyzipper.AESZipFile(buf, "w", compression=pyzipper.ZIP_DEFLATED, **kw) as z:
        if password:
            z.setpassword(password.encode())
        for n, d in files.items():
            z.writestr(n, d)
    return buf.getvalue()


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    return TestClient(create_app())


def test_each_sample_becomes_a_case(client, tmp_path: Path) -> None:
    inner = _zip({"factura_0187.js": b"WScript.Echo('Factura 2026-0187')"}, "infected")
    outer = _zip({"factura_0187.vbs": b"MsgBox \"Factura 2026-0187\"", "lote/inner.zip": inner}, "infected")
    r = client.post("/api/cases/unwrap", files={"file": ("lote.zip", outer)})
    assert r.status_code == 201, r.text
    body = r.json()
    names = sorted(c["original"]["filename"] for c in body["cases"])
    assert names == ["factura_0187.js", "factura_0187.vbs"]
    js = next(c for c in body["cases"] if c["original"]["filename"].endswith(".js"))
    assert js["unwrapped_from"]["archive"] == "lote.zip" and js["unwrapped_from"]["inner"] == ["inner.zip"]
    assert js["task"]["id"]
    assert not any(c["original"]["filename"].endswith(".zip") for c in body["cases"])


def test_user_password_and_wrong_password(client) -> None:
    arc = _zip({"a.txt": b"Factura 2026-0187"}, "Fct-0187-pw")
    assert client.post("/api/cases/unwrap", files={"file": ("x.zip", arc)}).status_code == 400
    r = client.post("/api/cases/unwrap", data={"password": "Fct-0187-pw"}, files={"file": ("x.zip", arc)})
    assert r.status_code == 201 and r.json()["cases"][0]["original"]["filename"] == "a.txt"


def test_not_an_archive_is_refused(client) -> None:
    r = client.post("/api/cases/unwrap", files={"file": ("factura.txt", b"Factura 2026-0187")})
    assert r.status_code == 400
