"""Loaders that looked like ordinary programs: signed files rewritten afterwards, .NET programs that decrypt or bring another one
and start it in memory, Go crypters, and text without words used as padding."""

from __future__ import annotations

import base64
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms  # noqa: E402

from docutracex import dotnet  # noqa: E402
from docutracex.golang import detect, goresym  # noqa: E402
from docutracex.parsers import lief_info, pe, pe_rules  # noqa: E402


# --- signatures --------------------------------------------------------------------------
def _lief(tmp_path: Path, data: bytes) -> dict[str, str]:
    p = tmp_path / "a.exe"
    p.write_bytes(data)
    return {f["rule"]: f["severity"] for f in lief_info.parse(p, "a.exe")["findings"]} if _takes_loc() else \
        {f["rule"]: f["severity"] for f in lief_info._pe_findings(lief_info.parse(p), "a.exe")}


def _takes_loc() -> bool:
    import inspect
    return len(inspect.signature(lief_info.parse).parameters) > 1


def _directory(data: bytes, at: int, size: int) -> bytes:
    raw = bytearray(data)
    head = int.from_bytes(raw[0x3C:0x40], "little")
    raw[head + 24 + 112 + 32:head + 24 + 112 + 40] = at.to_bytes(4, "little") + size.to_bytes(4, "little")
    return bytes(raw)


def test_a_program_rewritten_after_being_signed(tmp_path) -> None:
    sample = ms.rewritten_after_signing_exe()
    assert _lief(tmp_path, sample)["pe_signature_lost"] == "high"
    # cut short (the signature is what is missing), never signed, and wiped with zeros: nothing was put there
    assert "pe_signature_lost" not in _lief(tmp_path, _directory(sample, len(sample) + 512, 0x2600))
    assert "pe_signature_lost" not in _lief(tmp_path, _directory(sample, 0, 0))
    assert "pe_signature_lost" not in _lief(tmp_path, _directory(sample + b"\0" * 0x3000, len(sample), 0x2600))


@pytest.mark.parametrize("company, subject, hit", [
    ("Microsoft Corporation", "C=US, O=Router Factory Example Inc., CN=Router Factory Example Inc.", True),
    ("Microsoft Corporation", "C=US, O=Microsoft Corporation, CN=Microsoft Windows", False),
    ("NVIDIA Corporation", "CN=Tienda Example SL", True),
    ("Tienda Example SL", "O=Otra Example SL", False),          # small makers use the certificate of others
    ("Intelligent Shelves Example", "O=Otra Example SL", False),  # it begins like Intel, and is not
])
def test_a_big_maker_signs_its_own_programs(company, subject, hit) -> None:
    info = {"version_info": [{"key": "CompanyName", "value": company}], "signatures": [{"signers": [{"subject": subject}], "certificates": []}],
            "signature_check": "OK"}
    assert ("pe_signed_by_other" in {f["rule"] for f in lief_info._pe_findings(info, "x")}) is hit


# --- text without words ------------------------------------------------------------------
def test_text_without_words_is_told_from_ordinary_data() -> None:
    rng = random.Random(1)
    prose = b"The value of the invoice cannot be empty; check the number, the date and the supplier before sending it. " * 200
    ordinary = [prose, prose.decode().encode("utf-16-le"), base64.b64encode(rng.randbytes(30000)), rng.randbytes(30000).hex().encode(),
                rng.randbytes(30000), bytes(30000), b"\n".join(b"%d,%d,%d" % (i, i * 7, i % 13) for i in range(3000))]
    assert [pe_rules._nonsense(x) for x in ordinary] == [0] * len(ordinary)
    assert "pe_nonsense_text" in {f["rule"] for f in _pe_findings(ms.rewritten_after_signing_exe())}


def _pe_findings(data: bytes) -> list[dict]:
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "a.exe"
        p.write_bytes(data)
        got = pe.analyze(p, "a.exe") if hasattr(pe, "analyze") else pe.analyze_pe(p, "a.exe")
    return got["findings"]


def test_a_64_bit_net_program_has_no_imports_and_that_is_normal() -> None:
    import binkit as bk
    spec = {"assembly": "Tienda", "version": (1, 0, 0, 0), "refs": [("mscorlib", (4, 0, 0, 0))],
            "types": [{"ns": "Tienda", "name": "Program", "methods": [{"name": "Main", "entry": True, "ops": [("ret",)]}]}]}
    data = bytearray(bk.pe(bits=64, dotnet_md=spec))
    head = int.from_bytes(data[0x3C:0x40], "little")
    data[head + 24 + 112 + 8:head + 24 + 112 + 16] = bytes(8)                # as the 64-bit compiler leaves it
    assert "pe_no_imports" not in {f["rule"] for f in _pe_findings(bytes(data))}


# --- .NET --------------------------------------------------------------------------------
def _net(types: int = 5, **apis: list[str]) -> dict:
    full = {"asm": "System.Reflection.Assembly", "base": "System.Reflection.MethodBase", "aes": "System.Security.Cryptography.SymmetricAlgorithm"}
    return {"types": [{}] * types, "apis": [{"type": full[k], "members": v} for k, v in apis.items() if k in full], "typerefs": apis.get("refs") or []}


@pytest.mark.parametrize("r, want", [
    (_net(asm=["Load", "get_EntryPoint"], base=["Invoke"], aes=["CreateDecryptor"]), {"dotnet:decrypts_and_runs": "high"}),
    (_net(asm=["LoadFile", "get_EntryPoint"], base=["Invoke"], refs=["System.Net.WebClient"]), {"dotnet:downloads_and_runs": "high"}),
    (_net(300, asm=["LoadFile", "get_EntryPoint"], base=["Invoke"], refs=["System.Net.WebClient"]), {"dotnet:downloads_and_runs": "medium"}),
    # a host that starts programs from the disk; plug-ins; a program that decrypts its settings
    (_net(asm=["Load", "get_EntryPoint"], base=["Invoke"]), {}),
    (_net(asm=["LoadFrom"], base=["Invoke"], aes=["CreateDecryptor"], refs=["System.Net.WebClient"]), {}),
    (_net(asm=["get_EntryPoint"], base=["Invoke"], aes=["CreateDecryptor"]), {}),
])
def test_a_program_that_starts_another_in_memory(r, want) -> None:
    assert {f["rule"]: f["severity"] for f in dotnet._runs_in_memory(r, "x")} == want


def test_a_resource_kept_as_base64_text_is_opened_with_the_key_beside_it() -> None:
    r = dotnet.parse(ms.dotnet_memory_runner_exe())
    raw = next(x["_data"] for x in r["resources"] if x["name"] == "visor.pkg")
    assert dotnet._keyed(raw, r["strings"]) is None
    how, plain, ext = dotnet._keyed(dotnet._from_base64(raw), r["strings"])
    assert plain[:2] == b"MZ" and ext == "dll" and "aes" in how.lower()
    assert dotnet._from_base64(b"A plain text, with its spaces. " * 60) is None
    assert {"dotnet:decrypts_and_runs", "dotnet:downloads_and_runs"} <= {f["rule"] for f in dotnet._findings({"label": "x", "result": r})}


# --- Go ----------------------------------------------------------------------------------
def test_names_that_nobody_would_write() -> None:
    assert all(detect._random_name(n) for n in ("qLfVwJaKpr", "zTnGbXeYmd", "gWdPzJxLcf"))
    assert not any(detect._random_name(n) for n in ("IsBadReadPtr", "VirtualAllocEx", "processRelocField", "handleRequest", "ServeHTTP", "newJSONDecoder",
                                                    "loadConfig", "parseURL", "runServer", "GetOffset"))


def test_a_go_program_that_loads_another_by_hand() -> None:
    t = detect.identify(ms.go_memory_loader_exe())["traits"]
    assert t["random_names"]["count"] == 6 and "RunPE" in t["loader_names"]
    # the same calls in a library are not the author's; one alone is not a loader; a few short names are not a crypter
    assert detect.own_code_signs(["golang.org/x/sys/windows.VirtualAllocEx", "golang.org/x/sys/windows.WriteProcessMemory", "main.main"]) == {}
    assert detect.own_code_signs(["main.VirtualAlloc", "main.main"]) == {}
    assert "random_names" not in detect.own_code_signs(["main.qLfVwJaKpr", "main.main", "main.run", "main.loadConfig"])


def test_goresym_goes_without_types_when_they_do_not_fit(tmp_path, monkeypatch) -> None:
    calls = []

    def run(cmd, label, **kw):  # noqa: ANN001, ANN003, ANN202
        calls.append(cmd)
        big = "-t" in cmd
        return {"command": " ".join(cmd), "returncode": 0, "output": "{" + " " * 5000 if big else '{"Version": "1.22.7", "UserFunctions": [{}]}'}
    monkeypatch.setattr(goresym, "MAX_OUT", 4096)
    monkeypatch.setattr(goresym, "executable", lambda: tmp_path / "GoReSym")
    monkeypatch.setattr(goresym, "run", run)
    got = goresym.analyze(tmp_path / "a.exe")
    assert len(calls) == 2 and got["version"] == "1.22.7" and got["user_functions"] == 1 and got["without_types"] and not got.get("error")
