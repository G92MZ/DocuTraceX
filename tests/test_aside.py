"""One function on a file of a case, in its container (``docutracex/aside.py``). Windows has the containers: elsewhere the
process is a real one too, only not contained, so that what goes in and what comes out is the same."""

from __future__ import annotations

import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from docutracex import aside, cases, hexview, isolation, unwrap
from docutracex.config import settings
from docutracex.storage import CasePaths

win = pytest.mark.skipif(os.name != "nt", reason="AppContainer is of Windows")


@pytest.fixture()
def apart(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201
    """Every function marked runs in a process of its own; the list says in which folder each time."""
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    monkeypatch.setenv("DOCUTRACEX_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("DOCUTRACEX_PYTHON", sys.executable)
    monkeypatch.setattr(isolation, "_STATE", {})
    where: list[str] = []
    if os.name == "nt":
        monkeypatch.setenv("DOCUTRACEX_ISOLATION", "required")
        real = isolation.start

        def start(cmd, root, *a, **k):  # noqa: ANN001, ANN202
            where.append(Path(root).name)
            return real(cmd, root, *a, **k)
    else:
        monkeypatch.setattr(isolation, "usable", lambda: True)

        def start(cmd, root, env=None, cwd=None, light=False):  # noqa: ANN001, ANN202
            where.append(Path(root).name)
            d = Path(tempfile.mkdtemp(prefix="run-", dir=tmp_path))
            (d / "tmp").mkdir()
            e = {**(env or os.environ), isolation.ENV: str(root), isolation.ENV_TMP: str(d / "tmp"), isolation.ENV_DESK: str(d),
                 "PYTHONPATH": str(Path(isolation.__file__).parents[1])}
            return SimpleNamespace(dir=d, cmd=cmd, env=e, close=lambda: None)
    monkeypatch.setattr(isolation, "start", start)
    return where


def _zip(**files: bytes) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, v in files.items():
            z.writestr(n.replace("__", "."), v)
    return b.getvalue()


def test_data_there_and_back() -> None:
    v = {"a": [1, 2.5, None, True, "é"], "b": b"\x00\xff", "t": (1, (b"x",)), "p": Path("a/b"), "n": {3: "x"}, "@b": "not bytes"}
    assert aside.unpack(aside.pack(v)) == v


def test_an_upload_is_identified_apart(apart: list[str]) -> None:
    m = cases.create_case(io.BytesIO(b"%PDF-1.4\n%%EOF\n"), "factura.pdf")
    assert apart == [m["analysis_id"]]
    assert m["format"]["detected"]["tool"] == "libmagic" and m["format"]["discrepancy"]


def test_a_file_that_breaks_the_reader_is_still_a_case(apart: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(aside, "_answer", lambda _p: None)
    m = cases.create_case(io.BytesIO(b"x"), "a.txt")
    assert "could not be identified" in m["format"]["detected"]["error"] and m["state"] == "created"


def test_unwrap_apart(apart: list[str], tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir()
    (work / "lote.zip").write_bytes(_zip(uno__zip=_zip(a__js=b"var a;"), b__txt=b"hola"))
    found, report = unwrap.samples(work / "lote.zip", "", work / "x")
    assert apart == ["work"] and report["kind"] == "zip"
    assert {(s["name"], Path(s["path"]).read_bytes(), tuple(s["inner"])) for s in found} == {("a.js", b"var a;", ("uno.zip",)), ("b.txt", b"hola", ())}
    assert unwrap.sample_bag(work / "lote.zip")[0] is False
    (work / "no.bin").write_bytes(b"nothing here")
    with pytest.raises(unwrap.NotAnArchive, match="not a supported archive"):          # the same error, of the same class
        unwrap.samples(work / "no.bin", "", work / "y")


def test_only_files_of_its_own_folder_come_out_of_an_archive(tmp_path: Path) -> None:
    root, out = tmp_path / "work", tmp_path / "private.txt"
    (root / "x").mkdir(parents=True)
    out.write_text("private")
    good = root / "x" / "a.js"
    good.write_text("a")
    names = [good, out, root / ".." / "private.txt", root / "x", root / "missing", None, 7]
    if os.name != "nt":
        (root / "x" / "link").symlink_to(out)
        names.append(root / "x" / "link")
    kept, _ = unwrap._of_its_own(([{"name": "n", "path": p} for p in names], {}), root)
    assert [s["path"] for s in kept] == [good]
    with pytest.raises(unwrap.UnwrapError):
        unwrap._of_its_own(([{"name": "n", "path": out}], {}), root)


def test_hex_structures_and_decoding(apart: list[str]) -> None:
    root = CasePaths("20261224-000000-abcdef12").root
    (root / "original").mkdir(parents=True)
    f = root / "original" / "a.bin"
    f.write_bytes(b"aG9sYQ==")
    assert hexview.structures(f) == [] and not apart                                 # neither a PE nor an ELF: nothing to read
    r = hexview.decode_preview(f, 0, 8, "base64")
    assert r["size"] == 4 and apart == [root.name]
    with pytest.raises(ValueError):
        hexview.decode_preview(f, 0, 8, "nonsense")


def test_what_dynamic_opens(apart: list[str]) -> None:
    from docutracex.dynamic import runs, setnames
    files = runs.open_container(_zip(factura__js=b"var a;", leeme__txt=b"x"), "factura.zip")
    assert sorted(files) == [("factura.js", b"var a;"), ("leeme.txt", b"x")] and len(apart) == 1
    assert runs.open_container(b"Rar!\x1a\x07\x00broken", "x.rar") == [] and runs.OPEN_ERRORS.pop("x.rar", "")
    assert setnames.fix(b"MZ no", [("a.dll", b"MZ no")]) == ([("a.dll", b"MZ no")], [], [])
    assert runs.pyinstaller_parts(b"MZ plain", "a.exe") is None and len(apart) == 3


def test_an_answer_that_is_not_one(tmp_path: Path) -> None:
    p = tmp_path / "answer.json"
    assert aside._answer(p) is None
    for text in ("[1]", "no", "[" * 200_000):
        p.write_text(text)
        assert aside._answer(p) is None
    if os.name != "nt":
        p.unlink()
        (tmp_path / "secret").write_text("{}")
        p.symlink_to(tmp_path / "secret")
        assert aside._answer(p) is None


def test_only_its_own_errors_come_back() -> None:
    assert isinstance(aside._error("docutracex.unwrap", "NotAnArchive", "x"), unwrap.NotAnArchive)
    assert isinstance(aside._error("docutracex.unwrap", "TimeoutError", "x"), TimeoutError)
    for name in ("SystemExit", "Path", "unlock", "__class__"):
        assert type(aside._error("docutracex.unwrap", name, "x")) is RuntimeError


def test_without_containers_and_one_python_it_is_the_same_function(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCUTRACEX_ISOLATION", "off")
    monkeypatch.setattr(aside, "_other_python", lambda: None)
    monkeypatch.setattr(aside, "_run", lambda *_a: pytest.fail("no container was asked for"))
    f = tmp_path / "a.zip"
    f.write_bytes(_zip(a__js=b"x"))
    assert unwrap.samples(f, "", tmp_path / "x")[0][0]["name"] == "a.js"


def test_without_containers_the_portable_python_reads_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The web service may run on a Python without the libraries that read files."""
    monkeypatch.setenv("DOCUTRACEX_ISOLATION", "off")
    monkeypatch.setenv("DOCUTRACEX_PYTHON", sys.executable)
    monkeypatch.setattr(aside, "_other_python", lambda: Path(sys.executable))
    monkeypatch.setattr(isolation, "start", lambda *_a, **_k: None)
    ran = []
    real = aside._run
    monkeypatch.setattr(aside, "_run", lambda f, *a, **k: ran.append((f.__name__, k.get("contained", True))) or real(f, *a, **k))
    f = tmp_path / "a.zip"
    f.write_bytes(_zip(a__js=b"x"))
    assert unwrap.samples(f, "", tmp_path / "x")[0][0]["name"] == "a.js" and ran == [("samples", True), ("samples", False)]
    with pytest.raises(unwrap.NotAnArchive):
        (tmp_path / "b").write_bytes(b"no")
        unwrap.samples(tmp_path / "b", "", tmp_path / "y")


@pytest.mark.skipif(os.name == "nt", reason="there it has one")
def test_required_and_no_container(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DOCUTRACEX_ISOLATION", "required")
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    with pytest.raises(isolation.Unavailable):
        cases.create_case(io.BytesIO(b"x"), "a.txt")
    assert not list((tmp_path / "cases").iterdir())                                   # and no half-made case is left


def test_registry_reads(apart: list[str], tmp_path: Path) -> None:
    duckdb = pytest.importorskip("duckdb")
    from docutracex.registry import remote, store
    root = CasePaths("20261224-000000-abcdef12").root
    db = store.db_path(root)
    db.parent.mkdir(parents=True)
    with duckdb.connect(str(db)) as con:
        con.execute("CREATE TABLE sources AS SELECT 1 AS id, 'NTUSER.DAT' AS name")
    r = remote.call("query", path=db, sql="SELECT * FROM sources")
    assert "NTUSER.DAT" in str(r) and apart == [root.name]
    with pytest.raises(ValueError, match="nothing"):
        remote.call("query", path=db, sql="SELECT * FROM nothing")


def test_code_decompiled_later(apart: list[str]) -> None:
    from docutracex.codeanalysis import available
    from docutracex.codeanalysis import case as code
    from docutracex.dotnet import decompile as net
    root = CasePaths("20261224-000000-abcdef12").root
    (root / "original").mkdir(parents=True)
    f = root / "original" / "a.exe"
    f.write_bytes(b"MZ not a program")
    r = code._decompile(root, f, "native", [4096, 8192])
    assert set(r) == {4096, 8192} and apart == [root.name]
    assert code._cfg(root, f, "native", 4096)["status"] == ("failed" if available() else "unavailable")
    if not net.ilspy_available():
        with pytest.raises(RuntimeError, match="not provisioned"):
            net.decompile(root, f, {"sha256": "a" * 64}, [])
        assert apart == [root.name] * 3


def test_what_the_decompiler_says_is_put_in_form() -> None:
    from docutracex.codeanalysis import case as code
    from docutracex.dotnet import decompile as net
    good = {"status": "ok", "code": "int f(void);", "ops": []}
    r = code._sound({1: good, 2: {"status": "ok"}, 3: "no", 4: {"status": "failed", "ops": "x"}, 99: good}, [1, 2, 3, 4, 5])
    assert set(r) == {1, 2, 3, 4, 5} and r[1] == good and {r[i]["status"] for i in (2, 3, 4, 5)} == {"failed"} and "ops" not in r[4]
    assert code._sound(None, [1])[1]["status"] == "failed"
    with pytest.raises(RuntimeError):
        net._whole({"methods": []}, Path("."))
