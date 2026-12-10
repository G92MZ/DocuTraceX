"""ConfuserEx control-flow flattening rebuilt in execution order (dotnet/unflatten.py, de4dot step 2)."""

from __future__ import annotations

import zipfile
from pathlib import Path

import dnfile
import pytest

from docutracex import dotnet
from docutracex.dotnet import cil, decompile, unflatten

ROOT = Path(__file__).resolve().parent.parent


def _mutated(tmp_path: Path) -> Path:
    p = tmp_path / "mut.dll"
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        p.write_bytes(z.read("dotnet/sample_dotnet_confuser_mutated.dll", pwd=b"infected"))
    return p


def test_cctor_unflattened(tmp_path: Path) -> None:
    src = _mutated(tmp_path)
    dst = tmp_path / "flat.dll"
    r = unflatten.unflatten(src, dst)
    assert r["methods"] == 1
    d = r["details"][0]
    assert d["method"] == "<Module>::.cctor" and d["cases"] == 7 and d["size_after"] < d["size_before"]
    assert src.stat().st_size == dst.stat().st_size
    pe = dnfile.dnPE(str(dst))
    il = cil.il_listing(pe, 1, cil._owners(pe.net.mdtables))
    text = "\n".join(il)
    assert "switch" not in text and "rem.un" not in text and "739982445" not in text     # dispatcher and tails gone
    assert il[0].endswith("ldc.i4 64") and il[-1].endswith("ret")
    assert text.index("InitializeArray") < text.index("BlockCopy") < text.index("Assembly::Load")


def test_semantics_kept(tmp_path: Path) -> None:
    """The ConfuserEx analysis (CIL emulation of the cctor) finds the same embedded assembly in the rebuilt copy."""
    src = _mutated(tmp_path)
    dst = tmp_path / "flat.dll"
    unflatten.unflatten(src, dst)
    a = dotnet.parse(src.read_bytes()).get("_confuser_assemblies") or []
    b = dotnet.parse(dst.read_bytes()).get("_confuser_assemblies") or []
    assert a and a == b


def test_unflattened_methods_left_alone(tmp_path: Path) -> None:
    p = tmp_path / "plain.exe"
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        p.write_bytes(z.read("dotnet/sample_dotnet_decompile.exe", pwd=b"infected"))
    r = unflatten.unflatten(p, tmp_path / "out.exe")
    assert r["methods"] == 0 and (tmp_path / "out.exe").read_bytes() == p.read_bytes()


def test_decompile_cleanup_runs_both(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(decompile, "de4dot_command", lambda: None)
    monkeypatch.setattr(decompile, "_store", lambda root: tmp_path)
    data: dict = {}
    asm = decompile._cleaned(tmp_path, _mutated(tmp_path), "e" * 64, True, data)
    assert asm.name.endswith(".renamed.bin")
    assert "control flow unflattened in 1 method(s)" in data["renamer"]
    assert data["unflattened"][0]["method"] == "<Module>::.cctor"


def test_expression_predicate(tmp_path: Path) -> None:
    """ConfuserEx's Expression predicate (an IL expression instead of ``ldc K; xor``) is evaluated."""
    src = tmp_path / "expr.dll"
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        src.write_bytes(z.read("dotnet/sample_dotnet_confuser_expr.dll", pwd=b"infected"))
    dst = tmp_path / "flat.dll"
    r = unflatten.unflatten(src, dst)
    d = r["details"][0]
    assert d["predicate"] == "expression" and d["method"] == "<Module>::.cctor" and d["blocks"] == 6
    a = dotnet.parse(src.read_bytes()).get("_confuser_assemblies") or []
    b = dotnet.parse(dst.read_bytes()).get("_confuser_assemblies") or []
    assert a and a == b
    assert a == (dotnet.parse(_mutated(tmp_path).read_bytes()).get("_confuser_assemblies") or [])


def test_x86_predicate_emulated() -> None:
    """The native method of an x86 predicate runs under Unicorn (one int argument, result in eax)."""
    pytest.importorskip("unicorn")
    code = bytes.fromhex("8b442404" "69c01b2c0000" "83f051" "83c007" "c3")   # ((x * 0x2C1B) ^ 0x51) + 7
    for x in (0, 5, 0xFFFFFFFF):
        assert unflatten.emulate_x86(code, x) == ((x * 0x2C1B ^ 0x51) + 7) & 0xFFFFFFFF
    assert unflatten.emulate_x86(b"\xeb\xfe", 1) is None                 # never returns: not a predicate


def test_merges_shared_tails_and_prefix_branch(tmp_path: Path) -> None:
    """A block entered with two states, if / else arms meeting on one ``pop; br head`` and a branch
    before the dispatcher (as real ConfuserEx builds emit them) are rebuilt, with valid targets."""
    src = tmp_path / "branchy.dll"
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        src.write_bytes(z.read("dotnet/sample_dotnet_confuser_branchy.dll", pwd=b"infected"))
    dst = tmp_path / "flat.dll"
    r = unflatten.unflatten(src, dst)
    assert r["methods"] == 1 and r["details"][0]["method"] == "<Module>::.cctor"
    pe = dnfile.dnPE(str(dst))
    text = "\n".join(cil.il_listing(pe, 1, cil._owners(pe.net.mdtables)))
    assert "switch" not in text and "rem.un" not in text
    a = dotnet.parse(src.read_bytes()).get("_confuser_assemblies") or []
    b = dotnet.parse(dst.read_bytes()).get("_confuser_assemblies") or []
    assert a and a == b
