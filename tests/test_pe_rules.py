"""What a program allows by its imports, how it is built, its name and the commands it carries."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from docutracex.parsers import msi, pe_rules, shortcut

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))


def _ms():
    import samplegen
    return samplegen.load()


def _by(names: str) -> dict[str, str]:
    return {r[0]: r[1] for r in pe_rules.by_imports(set(names.lower().split()))}


@pytest.mark.parametrize(("names", "rule", "severity"), [
    ("OpenProcess VirtualAllocEx WriteProcessMemory CreateRemoteThread", "pe_inject_imports", "high"),
    ("URLDownloadToFile CreateProcess", "pe_download_run", "high"),
    ("CryptUnprotectData", "pe_dpapi_imports", "medium"),
    ("OpenSCManager CreateService", "pe_service_imports", "medium"),
    ("VirtualAlloc VirtualProtect", "pe_memory_imports", "low"),
])
def test_imports(names: str, rule: str, severity: str) -> None:
    assert _by(names).get(rule) == severity


def test_an_ordinary_program_allows_nothing_serious() -> None:
    got = _by("CreateFile ReadFile WriteFile CreateProcess WaitForSingleObject LoadLibrary GetProcAddress RegOpenKeyEx RegSetValueEx "
              "HttpSendRequest InternetOpen CryptHashData VirtualAlloc IsDebuggerPresent MessageBox")
    assert not {r for r, s in got.items() if s == "high"}


def test_section_names_of_packers() -> None:
    assert pe_rules.packer_of("UPX0") == "UPX" and pe_rules.packer_of(".vmp1") == "VMProtect"
    assert pe_rules.packer_of(".ent83") == "ent8" and pe_rules.packer_of(".ent8x") is None
    assert pe_rules.packer_of(".mewstuff") is None and pe_rules.packer_of(".text") is None


@pytest.mark.parametrize(("name", "found"), [
    ("factura.pdf.exe", True), ("factura" + " " * 20 + ".exe", True), ("factura\u202efdp.exe", True),
    ("visor.exe", False), ("visor-4.2.0.exe", False), ("jquery.min.js", False)])
def test_disguised_names(name: str, found: bool) -> None:
    assert bool(pe_rules.disguised_name(name)) is found


def test_words_of_the_project() -> None:
    assert pe_rules.pdb_words(r"C:\src\Stealer\x64\Release\a.pdb")
    assert pe_rules.pdb_words(r"C:\src\Injector\a.pdb") and not pe_rules.pdb_words(r"C:\src\visor\Release\visor.pdb")


def test_commands_among_the_strings() -> None:
    got = {}
    pe_rules.commands(b"\0\1Usage: tool [options]\0" + "vssadmin delete shadows /all".encode("utf-16-le") + b"\0\0",
                      lambda rule, sev, detail, ev: got.update({rule: sev}))
    assert got == {"cmd_recovery_off": "high"}


def _high(mod, tmp_path: Path, name: str, data: bytes) -> set[str]:
    p = tmp_path / name
    p.write_bytes(data)
    r = mod.analyze_pe(p, name) if name.endswith(".exe") else mod.analyze_msi(p, name) if name.endswith(".msi") else mod.analyze_any(p, name)
    return {f["rule"] for f in r["findings"] if f["severity"] == "high"}


def test_the_samples(tmp_path: Path) -> None:
    ms = _ms()
    assert {"pe_inject_imports", "pe_download_run", "pe_pdb_words", "cmd_recovery_off", "cmd_task_loose",
            "cmd_defender_off"} <= _high(msi, tmp_path, "agente.exe", ms.command_agent_exe())
    assert _high(msi, tmp_path, "visor.msi", ms.user_folder_msi()) == {"msi_runs_from_user_folder", "msi_decoy_installer"}
    assert _high(shortcut, tmp_path, "visor.rdp", ms.rogue_rdp()) == {"rdp_shares_computer"}
    assert _high(shortcut, tmp_path, "f.library-ms", ms.remote_library_ms()) == {"library_remote_location"}


def test_an_installer_that_runs_its_own_program_is_not_high(tmp_path: Path) -> None:
    from msikit import build_msi
    blob = build_msi({
        "Property": (["Property:s", "Value:s"], [("ProductName", "Visor"), ("Manufacturer", "Contoso")]),
        "Directory": (["Directory:s", "Directory_Parent:s", "DefaultDir:s"], [
            ("TARGETDIR", None, "SourceDir"), ("ProgramFilesFolder", "TARGETDIR", "."), ("INSTALLDIR", "ProgramFilesFolder", "Visor")]),
        "Component": (["Component:s", "Directory_:s"], [("Main", "INSTALLDIR")]),
        "File": (["File:s", "Component_:s", "FileName:s", "FileSize:i4", "Sequence:i2"], [("Exe", "Main", "visor.exe", 10, 1)]),
        "CustomAction": (["Action:s", "Type:i2", "Source:s", "Target:s"], [
            ("Launch", 18, "Exe", "/configure"), ("Clean", 34, "INSTALLDIR", 'cmd.exe /c del "[INSTALLDIR]old.cfg"'),
            ("Script", 38, None, 'Session.Property("READY") = "1"')])}, streams={})
    assert _high(msi, tmp_path, "visor.msi", blob) == set()
