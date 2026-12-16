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


def test_programs_in_a_zip_are_not_split(tmp_path: Path) -> None:
    """A .jar or a frozen Python program (EXE + library.zip) is one sample: never unpacked into its classes."""
    from docutracex import unwrap
    jar = _zip({"META-INF/MANIFEST.MF": b"Main-Class: FacturaLoader\n", "FacturaLoader.class": b"\xca\xfe\xba\xbe"}, None)
    frozen = _zip({"visor/visor.exe": b"MZ factura", "visor/lib/library.zip": _zip({"visor__main__.pyc": b"x"}, None)},
                  None)
    for name, data, what in (("factura.jar", jar, "Java archive"), ("visor.zip", frozen, "frozen Python program")):
        (tmp_path / name).write_bytes(data)
        with pytest.raises(unwrap.NotAnArchive, match=what):
            unwrap.samples(tmp_path / name, "", tmp_path / f"w_{name}")
    (tmp_path / "lote.zip").write_bytes(_zip({"factura.jar": jar, "visor.zip": frozen, "f.vbs": b"MsgBox 1"}, "infected"))
    found, _ = unwrap.samples(tmp_path / "lote.zip", "infected", tmp_path / "w")
    assert sorted(f["name"] for f in found) == ["f.vbs", "factura.jar", "visor.zip"]
