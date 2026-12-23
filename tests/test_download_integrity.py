"""Nothing downloaded is run unless it is what was expected: installer pins and signed updates."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest

from tests.test_update_atomic import _load


def _setup():  # noqa: ANN202
    import setup_portable_python as S  # scripts/ is on the path (conftest)
    return S


def test_every_platform_has_its_pin(monkeypatch: pytest.MonkeyPatch) -> None:
    S = _setup()
    for plat in ("win32", "linux", "darwin"):
        for machine in ("AMD64", "arm64"):
            monkeypatch.setattr(S.sys, "platform", plat)
            monkeypatch.setattr(S.platform, "machine", lambda m=machine: m)
            for name in (S._pypy_asset(), S._node_asset()[0], S._pwsh_asset(), f"cfr-{S.CFR_VERSION}.jar"):
                if name != "pypy2.7-v7.3.17-aarch64.tar.bz2" or plat == "linux":
                    assert len(S.PINNED_SHA256[name]) == 64, name
    assert set(S.DIDIER_FILES) == set(S.DIDIER_SHA256)
    assert "master" not in S.BOXPS_ZIP + S.DIDIER_BASE


def test_a_changed_download_is_refused() -> None:
    S = _setup()
    with pytest.raises(ValueError, match="mismatch"):
        S._checked("cfr-0.152.jar", b"something else")
    with pytest.raises(ValueError, match="no known SHA-256"):
        S._checked("new.zip", b"")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("box-ps-x/box-ps.ps1", "evil")
    with pytest.raises(ValueError, match="pinned commit"):
        S._checked_tree("box-ps", buf.getvalue())


@pytest.fixture()
def signed(tmp_path: Path):  # noqa: ANN201
    pytest.importorskip("cryptography")
    import sign_release as R
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "VERSION").write_text("1.0.0")
    m = _load(tmp_path / "app")
    m.PUBLIC_KEY = R.keygen(tmp_path / "k.pem", b"una clave de prueba")
    assert R.sign(tmp_path / "k.pem", b"una clave de prueba", m._download_zip(), tmp_path / "dist") == "2.0.0"
    files = {n: (tmp_path / "dist" / n).read_bytes() for n in ("MANIFEST.sha256", "MANIFEST.sha256.sig")}
    m._asset = lambda version, name: files[name]
    return m, files, tmp_path / "app"


def test_a_signed_update_is_applied(signed) -> None:  # noqa: ANN001
    m, _, app = signed
    m.apply_update()
    assert (app / "VERSION").read_text() == "2.0.0"


@pytest.mark.parametrize("what", ["changed", "added", "removed", "older"])
def test_other_files_than_the_signed_ones_are_refused(signed, what: str) -> None:  # noqa: ANN001
    m, _, app = signed
    old = zipfile.ZipFile(io.BytesIO(m._download_zip()))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for n in old.namelist():
            data = old.read(n)
            if n.endswith("run.py"):
                if what == "removed":
                    continue
                data = b"evil" if what == "changed" else data
            if n.endswith("VERSION") and what == "older":
                data = b"0.9.0"
            z.writestr(n, data)
        if what == "added":
            z.writestr("DocuTraceX-main/json.py", "evil")
    m._download_zip = lambda: buf.getvalue()
    with pytest.raises(RuntimeError, match="nothing was changed"):
        m.apply_update()
    assert (app / "VERSION").read_text() == "1.0.0" and not (app / "run.py").exists()


def test_missing_or_foreign_signatures_are_refused(signed, tmp_path: Path) -> None:  # noqa: ANN001
    import sign_release as R
    m, files, app = signed
    good = files["MANIFEST.sha256.sig"]
    for bad in (bytes(64), good[:-1] + bytes([good[-1] ^ 1]), good[:10], b""):
        files["MANIFEST.sha256.sig"] = bad
        with pytest.raises(RuntimeError, match="NOT the author's"):
            m.apply_update()
    R.keygen(tmp_path / "other.pem", b"otra clave de prueba")
    R.sign(tmp_path / "other.pem", b"otra clave de prueba", m._download_zip(), tmp_path / "dist")
    files["MANIFEST.sha256.sig"] = (tmp_path / "dist" / "MANIFEST.sha256.sig").read_bytes()
    with pytest.raises(RuntimeError, match="NOT the author's"):
        m.apply_update()

    def gone(version: str, name: str) -> bytes:
        raise OSError("HTTP 404")
    m._asset = gone
    with pytest.raises(RuntimeError, match="not signed yet"):
        m.apply_update()
    assert (app / "VERSION").read_text() == "1.0.0"


def test_ed25519_agrees_with_cryptography(tmp_path: Path) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    m = _load(tmp_path)
    for i in range(12):
        k = Ed25519PrivateKey.generate()
        pub = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
        msg = bytes([i]) * i * 40
        sig = k.sign(msg)
        assert m.signature_ok(pub, msg, sig) and not m.signature_ok(pub, msg + b"x", sig)
        assert not m.signature_ok(pub, msg, sig[:32] + (int.from_bytes(sig[32:], "little") + m._L).to_bytes(33, "little")[:32])
