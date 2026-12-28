"""PE unpacker binaries must be resolved exclusively from tools/."""
from pathlib import Path

import pytest

from docutracex.parsers import unpack

TOOLS = [
    (unpack.upx_exe, "DOCUTRACEX_UPX", "upx", "upx.exe"),
    (unpack.sevenzip_exe, "DOCUTRACEX_7Z", "7zip", "7z.exe"),
    (unpack.innoextract_exe, "DOCUTRACEX_INNOEXTRACT", "innoextract", "innoextract.exe"),
    (unpack.die_exe, "DOCUTRACEX_DIEC", "die", "diec.exe"),
]

@pytest.fixture()
def box(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(unpack, "_tools_dir", lambda: tmp_path / "tools")
    monkeypatch.setenv("ProgramFiles", str(tmp_path / "pf"))
    for _, env, *_ in TOOLS:
        monkeypatch.delenv(env, raising=False)
    return tmp_path

def _touch(p: Path) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("")
    return p

@pytest.mark.parametrize("fn, env, sub, exe", TOOLS)
def test_lookup_only_uses_tools_folder(box: Path, monkeypatch: pytest.MonkeyPatch, fn, env, sub, exe):
    assert fn() is None
    # System installation, PATH and environment override are deliberately ignored.
    _touch(box / "pf" / exe)
    shim = _touch(box / "shim" / exe)
    monkeypatch.setattr(unpack.shutil, "which", lambda n: str(shim))
    pinned = _touch(box / "pinned" / exe)
    monkeypatch.setenv(env, str(pinned))
    assert fn() is None
    bundled = _touch(box / "tools" / sub / exe)
    assert fn() == bundled

def test_upx_not_found_message_says_where(box: Path, tmp_path: Path) -> None:
    res = unpack._unpack_upx(tmp_path / "x.exe", tmp_path / "out")
    assert res["status"] == "not_provisioned"
    assert "tools/upx" in res["detail"]


def test_java_and_node_of_the_computer_are_never_used(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only tools/ (or a DOCUTRACEX_* variable): not JAVA_HOME, not the PATH. The installer sees the same, so it
    downloads the Java runtime on a computer that has one of its own."""
    import shutil
    import sys

    from docutracex.config import settings
    from docutracex.parsers import boxjs
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import setup_portable_python as sp
    tools, own = tmp_path / "tools", tmp_path / "computer"
    for n in ("java", "java.exe", "node", "node.exe"):
        _touch(own / "bin" / n)
    monkeypatch.setattr(settings, "tools_dir", tools)
    monkeypatch.setattr(sp, "JRE_DIR", tools / "jre")
    monkeypatch.setattr(sp, "CFR_DIR", tools / "cfr")
    monkeypatch.setattr(shutil, "which", lambda n, *a, **k: str(own / "bin" / n))
    monkeypatch.setenv("JAVA_HOME", str(own))
    for v in ("DOCUTRACEX_JAVA", "DOCUTRACEX_NODE"):
        monkeypatch.delenv(v, raising=False)
    _touch(tools / "cfr" / "cfr-0.152.jar")
    assert settings.java_executable() is None and boxjs._node() is None
    asked: list[bool] = []
    monkeypatch.setattr(sp, "install_jre", lambda: asked.append(bool(_touch(tools / "jre" / "bin" / "java.exe"))) or True)
    assert not sp._cfr_ok() and sp.install_cfr() and asked == [True]
    assert settings.java_executable() == tools / "jre" / "bin" / "java.exe"
    node = _touch(tools / "node" / "node.exe")
    assert boxjs._node() == node
    monkeypatch.setenv("DOCUTRACEX_JAVA", str(own / "bin" / "java"))
    assert settings.java_executable() == own / "bin" / "java"          # pointed to by the user
