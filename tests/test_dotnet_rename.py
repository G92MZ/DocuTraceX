"""Own renamer for obfuscated .NET names (de4dot replacement, step 1)."""

from __future__ import annotations

import sys
from pathlib import Path

import dnfile

from docutracex.dotnet import decompile, rename


def _ms():
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import make_samples
    return make_samples


def _sample(tmp_path: Path) -> Path:
    p = tmp_path / "obf.exe"
    p.write_bytes(_ms().dotnet_obfuscated_names_exe())
    return p


def test_names_made_readable_in_place(tmp_path: Path) -> None:
    src = _sample(tmp_path)
    dst = tmp_path / "ren.exe"
    info = rename.rename(src, dst)
    assert rename.count_obfuscated(src) == 7
    assert info["renamed"] == 7 and info["left"] == 0 and info["skipped"] == 0
    assert src.stat().st_size == dst.stat().st_size          # nothing moved: same offsets, tokens, RVAs
    pe = dnfile.dnPE(str(dst))
    t = pe.net.mdtables
    assert [str(r.Name) for r in t.MethodDef.rows] == ["Main", "method_0", "method_1", "m2"]
    assert (str(t.TypeDef.rows[1].TypeNamespace), str(t.TypeDef.rows[1].TypeName)) == ("ns0", "Class0")
    assert [str(r.Name) for r in t.Field.rows] == ["field_0", "field_1"]
    # framework references are never touched
    assert "DownloadData" in [str(r.Name) for r in t.MemberRef.rows]


def test_obfuscated_heuristic() -> None:
    assert rename.obfuscated("\u200b\u200c") and rename.obfuscated("do") and rename.obfuscated("a b")
    assert not rename.obfuscated("Main") and not rename.obfuscated(".ctor") and not rename.obfuscated("<Main>d__0")
    assert not rename.obfuscated("InvoiceSync.Agent", "ns") and rename.obfuscated("\u202enet", "ns")


def test_decompile_uses_own_copy_without_de4dot(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(decompile, "de4dot_command", lambda: None)
    monkeypatch.setattr(decompile, "_store", lambda root: tmp_path)
    data: dict = {}
    asm = decompile._cleaned(tmp_path, _sample(tmp_path), "f" * 64, True, data)
    assert asm.name.endswith(".renamed.bin") and "own clean-up used instead" in data["de4dot"]
    assert data["renamer"].startswith("own renamer: 7 name(s)") and data["renamed_map"][0]["new"] == "method_0"
    assert decompile._renamed(asm)[2].endswith("::method_0")
