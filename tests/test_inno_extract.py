"""Entries and files of an Inno Setup installer read by DocuTraceX itself."""

from __future__ import annotations

import random
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from docutracex.dynamic import plan
from docutracex.parsers import inno_extract, inno_read, unpack

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import binkit as bk
import innokit
import zipcrypto

IDS = ["(5.5.0) (u)", "(5.5.0)", "(5.5.7) (u)", "(5.5.7)", "(6.0.0) (u)", "(6.1.0) (u)", "(6.3.0)", "(6.4.0.1)", "(6.4.3)",
       "(6.5.0)", "(6.5.2)", "(6.6.1)", "(6.7.0)", "(7.0.0.3)", "(7.2.0)"]
METHODS = ["cmLZMA2", "cmLZMA", "cmZip", "cmBzip", "cmStored"]


def _exe(n: int, seed: int) -> bytes:
    rnd = random.Random(seed)
    return b"MZ" + bytes(rnd.choice(b"\x00\x90\x55\x8b\xe8\xe9\xff\x01") for _ in range(n))    # full of CALL / JMP


FILES = [("{app}\\visor.exe", _exe(150_001, 1)), ("{app}\\leeme.txt", "Factura 2026-0187 ñ".encode() * 50),
         ("{tmp}\\vacio.dat", b""), ("{app}\\lib\\fac.dll", _exe(66_000, 2)), ("{sys}\\..\\..\\x.txt", b"outside")]


def _entries(ver: tuple[int, ...], unicode: bool) -> dict:
    signed = next(f for f in inno_extract._fields("RegistryEntry", ver, unicode) if f[0] == "RootKey")[1] == "i"
    hkcu = 0x80000001 - (1 << 32 if signed else 0)
    return {"Language": [{"Name": "es", "LanguageName": "Español"}],
            "Task": [{"Name": "auto", "Description": "Iniciar con Windows"}],
            "Registry": [{"Subkey": "Software\\Run", "ValueName": "Visor", "ValueData": '"{app}\\visor.exe" /bg',
                          "RootKey": hkcu, "Typ": "rtString", "Tasks": "auto", "Options": ["roUninsDeleteValue"]},
                         {"Subkey": "Software\\X", "ValueName": "b", "ValueData": "\x01\xff", "RootKey": hkcu, "Typ": "rtBinary"}],
            "Run": [{"Name": "{app}\\visor.exe", "Parameters": '--id "2026 0187"', "Wait": "rwNoWait", "ShowCmd": 0,
                     "Options": ["roPostInstall", "roSkipIfSilent"]}]}


def _setup(sid: str, **kw) -> bytes:  # noqa: ANN003
    ver = tuple(map(int, re.findall(r"\d+", sid)[:3]))
    return innokit.setup(f"Inno Setup Setup Data {sid}", header={"AppName": "Visor", "SlicesPerDisk": 1},
                         files=kw.pop("files", FILES), entries=_entries(ver, "(u)" in sid or ver >= (6, 3, 0)),
                         stub=lambda t: bk.pe(bits=32, gui=True, resources=[(10, t, 11111)]), **kw)


def _tree(d: Path) -> dict[str, bytes]:
    return {p.relative_to(d).as_posix(): p.read_bytes() for p in d.rglob("*") if p.is_file()}


@pytest.mark.parametrize("sid", IDS)
def test_every_version_and_method(sid: str, tmp_path: Path) -> None:
    for i, method in enumerate(METHODS):
        data = _setup(sid, method=method, solid=i % 2 == 0)
        r = inno_read.read(data)
        assert r["entries"] and not r["errors"], (r["errors"], r["entries_error"])
        out = tmp_path / method
        x = inno_extract.extract(data, r["offset1"], r["entries"], out)
        assert not x["errors"] and x["stored"] == len(x["files"]) == len(FILES)
        assert _tree(out) == {"{app}/visor.exe": FILES[0][1], "{app}/leeme.txt": FILES[1][1], "{tmp}/vacio.dat": b"",
                              "{app}/lib/fac.dll": FILES[3][1], "{sys}/x.txt": b"outside"}        # never outside
    text = inno_read.script_text(r)
    assert plan.inno_runs(text) == ['{app}\\visor.exe --id "2026 0187"']
    assert ('Root: HKCU; Subkey: "Software\\Run"; ValueType: string; ValueName: "Visor"; ValueData: """{app}\\visor.exe"" '
            '/bg"; Tasks: "auto"; Flags: uninsdeletevalue') in text
    assert 'ValueType: binary; ValueName: "b"; ValueData: "01 ff"' in text
    assert "Flags: postinstall skipifsilent nowait runhidden" in text


@pytest.mark.skipif(not shutil.which("innoextract"), reason="innoextract not installed")
@pytest.mark.parametrize("sid", IDS[:6])
def test_innoextract_reads_the_same(sid: str, tmp_path: Path) -> None:
    """An independent reader opens these setups and gives the same files (it reads up to Inno Setup 6.1)."""
    for method in METHODS:
        exe = tmp_path / "s.exe"
        exe.write_bytes(_setup(sid, method=method))
        out = tmp_path / method
        subprocess.run(["innoextract", "-e", "-m", "-d", str(out), str(exe)], check=True, capture_output=True)
        assert sorted(_tree(out).values()) == sorted(b for _, b in FILES)


def test_samples_through_the_unpack_step(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(unpack, "innoextract_exe", lambda: None)
    for name in ("sample_inno_header.exe", "sample_inno_files.exe"):
        exe = tmp_path / name
        exe.write_bytes(zipcrypto.read(ROOT / "samples" / "samples.zip", f"windows-pe/{name}"))
        res = unpack._unpack_inno(exe, tmp_path / "o" / name)
        assert res["status"] == "ok" and "3 file(s), every hash checked" in res["detail"]
        assert set(_tree(tmp_path / "o" / name)) == {"embedded/CompiledCode.bin", "install_script.iss",
                                                     "{app}/factura_viewer.exe", "{app}/leeme.txt", "{tmp}/fac.dll"}
        assert res["own"]["files"] == 3 and res["own"]["privileges"] == "lowest" and not res["own"]["errors"]
        assert res["own"]["sections"]["Run"] == [
            'Filename: "{app}\\factura_viewer.exe"; Parameters: "FACTURA20260187"; Flags: skipifnotsilent nowait runhidden']


def test_innoextract_only_when_the_own_reader_gives_no_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    ran = []

    def tool(path: Path, out: Path) -> dict:
        ran.append(path.name)
        (out / "app").mkdir(parents=True)
        (out / "app" / "old.exe").write_bytes(b"MZ")
        return {"status": "ok", "tool": "innoextract", "detail": "Inno Setup payload extracted"}
    monkeypatch.setattr(unpack, "_innoextract", tool)

    def go(name: str, data: bytes) -> tuple[dict, set[str]]:
        (tmp_path / name).write_bytes(data)
        res = unpack._unpack_inno(tmp_path / name, tmp_path / "o" / name)
        return res, set(_tree(tmp_path / "o" / name))
    res, _ = go("new.exe", _setup("(6.7.0)"))
    assert not ran and res["tool"] == "DocuTraceX Inno Setup reader"
    # one damaged file: the others are kept, and it is said
    bad = bytearray(_setup("(6.7.0)", method="cmStored", solid=False))
    bad[bad.rfind(b"outside")] ^= 1
    res, files = go("damaged.exe", bytes(bad))
    assert not ran and "4 of 5 file(s)" in res["detail"] and "hash mismatch" in res["detail"] and "{app}/visor.exe" in files
    # encrypted: innoextract has no password either
    res, files = go("password.exe", _setup("(6.7.0)", encrypted=True))
    assert not ran and "needs its password" in res["detail"] and files == {"install_script.iss"}
    # older than the layouts known: innoextract's files, with the script it does not give
    old = _setup("(5.5.0)").replace(b"Setup Data (5.5.0)", b"Setup Data (5.3.0)")
    res, files = go("old.exe", old)
    assert ran == ["old.exe"] and res["tool"] == "innoextract" and "app/old.exe" in files


def test_encrypted_and_damaged(tmp_path: Path) -> None:
    data = _setup("(6.7.0)", encrypted=True)
    r = inno_read.read(data)
    x = inno_extract.extract(data, r["offset1"], r["entries"], tmp_path / "a")
    assert r["encryption"] == "files" and x["encrypted"] == 5 and not x["files"] and "password" in x["skipped"][0]
    bad = bytearray(_setup("(6.7.0)", method="cmStored", solid=False))
    bad[bad.rfind(b"outside")] ^= 1
    r = inno_read.read(bytes(bad))
    x = inno_extract.extract(bytes(bad), r["offset1"], r["entries"], tmp_path / "b")
    assert len(x["files"]) == 4 and "hash mismatch" in x["errors"][0] and not (tmp_path / "b/{sys}/x.txt").exists()
    # disk-spanned: the data is in setup-1.bin
    assert "disk-spanned" in inno_extract.extract(data, 0, r["entries"], tmp_path / "c")["errors"][0]


def test_the_setup_version_is_not_an_ip() -> None:
    from docutracex import ioc
    text = "Inno Setup Setup Data (7.0.0.3) contacts 203.0.113.47"
    got = [i["value"] for i in ioc.extract([{"module": "pe", "location": "x", "text": text}])["iocs"] if i["type"] == "ipv4"]
    assert got == ["203.0.113.47"]


def test_a_layout_that_does_not_fit_is_noticed() -> None:
    data = _setup("(6.7.0)").replace(b"Setup Data (6.7.0)", b"Setup Data (6.6.0)")
    r = inno_read.read(data)
    assert r["entries"] is None and r["entries_error"]


def test_same_path_twice_and_device_names(tmp_path: Path) -> None:
    data = _setup("(6.7.0)", files=[("{app}\\a.exe", b"MZ32"), ("{app}\\A.exe", b"MZ64"), ("{app}\\con.txt", b"x"),
                                    ("{app}\\{{b}.txt", b"y")])
    r = inno_read.read(data)
    x = inno_extract.extract(data, r["offset1"], r["entries"], tmp_path)
    assert [f["name"] for f in x["files"]] == ["{app}/a.exe", "{app}/A,1.exe", "{app}/_con.txt", "{app}/{b}.txt"]


def test_fuzzed_setups_never_raise(tmp_path: Path) -> None:
    rnd = random.Random(187)
    for sid in ("(6.1.0) (u)", "(7.0.0.3)"):
        seed = _setup(sid, method="cmLZMA2")
        start = seed.find(b"Inno Setup Setup Data")
        good = inno_read.read(seed)
        for n in range(150):
            buf = bytearray(seed)
            for _ in range(rnd.randint(1, 8)):
                buf[rnd.randrange(start, len(buf))] = rnd.randrange(256)
            r = inno_read.read(bytes(buf))
            ents = (r or {}).get("entries") or good["entries"]
            inno_extract.extract(bytes(buf), good["offset1"], ents, tmp_path / str(n), timeout=5)
            for row in ents["FileLocation"]:                                      # and values no compiler would write
                row = dict(row, StartOffset=rnd.randrange(-5, 1 << 40), ChunkCompressedSize=rnd.randrange(-5, 1 << 40))
                inno_extract.extract(bytes(buf), good["offset1"], {**ents, "FileLocation": [row]}, tmp_path / "z", timeout=5)
