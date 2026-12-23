"""Every script and command rule has an example it must find, and ordinary code it must leave alone.

``data/rule_examples.txt`` has one line per rule: ``rule|language|code``. The words carry a ``¦`` in the middle so that an antivirus does
not take the file for the thing it describes; it is removed when the file is read. Every host and address is invented."""

from __future__ import annotations

from pathlib import Path

import pytest

from docutracex.parsers import script_rules as sr

LANGS = {"js": sr.JS, "ps": sr.PS, "vbs": sr.VBS, "bat": sr.BAT, "py": sr.PY, "java": sr.JAVA, "gen": sr.GEN}
EXAMPLES = [ln.replace("¦", "").split("|", 2) for ln in
            (Path(__file__).parent / "data" / "rule_examples.txt").read_text(encoding="utf-8").splitlines() if ln]


@pytest.mark.parametrize(("rule", "lang", "code"), EXAMPLES, ids=[e[0] for e in EXAMPLES])
def test_the_rule_finds_its_example(rule: str, lang: str, code: str) -> None:
    code = code.replace("\\n", "\n").replace("@A200@", "QUJD" * 60) if lang in ("py", "js") else code
    assert rule in {h["rule"] for h in sr.scan(code, LANGS[lang])}


def test_no_rule_without_an_example() -> None:
    ids = set(sr._COMPILED) | {c[0] for c in sr._COMBINED}
    assert ids == {e[0] for e in EXAMPLES}


def test_the_document_is_up_to_date() -> None:
    import importlib.util
    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("rules_doc", root / "scripts" / "rules_doc.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    text = mod.DOC.read_text(encoding="utf-8")
    assert mod.render(text) == text


ORDINARY = {
    sr.PS: """
# Installs the module. To turn the antivirus off, see Set-MpPreference -DisableRealtimeMonitoring (not done here)
param([string]$Path = "$env:ProgramFiles\\Acme")
$files = Get-ChildItem -Path $Path -Recurse -Filter *.dll
foreach ($f in $files) { Write-Host ("{0} {1}" -f $f.Name, $f.Length) }
Start-Process -FilePath "$Path\\setup.exe" -ArgumentList '/quiet' -Wait
$sig = Get-AuthenticodeSignature "$Path\\setup.exe"
Import-Module .\\Acme.psm1 -Force
""",
    sr.BAT: """
@echo off
rem builds the project
setlocal enabledelayedexpansion
set OUT=%~dp0build
if exist "%OUT%" rd /s /q "%OUT%"
for %%f in (*.c) do cl /nologo /c %%f /Fo"%OUT%\\%%~nf.obj"
reg query "HKLM\\SOFTWARE\\Microsoft\\VisualStudio" >nul 2>&1
exit /b %errorlevel%
""",
    sr.VBS: """
Option Explicit
Dim fso, f
' lists the files of a folder
Set fso = CreateObject("Scripting.FileSystemObject")
For Each f In fso.GetFolder(".").Files
  WScript.Echo f.Name & " " & f.Size
Next
""",
    sr.JS: """
const form = document.querySelector('form');
const re = /password/i;
let m; while ((m = re.exec(text)) !== null) { out.push(m.index); }
form.addEventListener('submit', async (ev) => { ev.preventDefault(); const r = await fetch('/api/items'); render(await r.json()); });
function run(cmd) { return cmd.exec(); }
""",
    sr.PY: """
import subprocess, socket, base64, zlib
def compile(self, source): return self.exec(source)
subprocess.run(["git", "status"], check=True)
cursor.execute("SELECT name FROM users")
data = zlib.decompress(base64.b64decode(blob))
time.sleep(5)
""",
    sr.GEN: """
#!/bin/sh
set -e
# curl https://files.example/i.sh | sh   (the old way)
PREFIX=${PREFIX:-/usr/local}
mkdir -p "$PREFIX/bin"
install -m 755 acme "$PREFIX/bin/acme"
rm -rf /tmp/acme-build
grep -q acme /etc/services || echo "not registered"
""",
}


@pytest.mark.parametrize("lang", sorted(ORDINARY))
def test_ordinary_code_has_no_high_finding_nor_chain(lang: str) -> None:
    hits = sr.scan(ORDINARY[lang], lang)
    assert [h["rule"] for h in hits if h["severity"] == "high"] == []
    assert sr.risk_escalation(hits) is None


def test_the_steps_of_an_attack_are_put_together() -> None:
    three = "Invoke-WebRequest $u -OutFile a.exe\nRegister-ScheduledTask -TaskName a -Action $x\nClear-EventLog -LogName Application"
    chain = sr.risk_escalation(sr.scan(three, sr.PS))
    assert chain and chain["severity"] == "medium" and "persistence" in chain["label"]
    strong = sr.risk_escalation(sr.scan("[Ref].Assembly.GetType('amsi" + "Utils')\nInvoke-WebRequest $u -OutFile a.exe", sr.PS))
    assert strong and strong["severity"] == "high"


def test_the_commands_inside_a_program_are_read_on_their_own() -> None:
    text = "Hello\nvssadmin delete " + "shadows /all /quiet\nusage: curl -o file"
    assert [h["rule"] for h in sr.scan_text(text)] == ["cmd_recovery_off"]


def _generator():
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import samplegen
    return samplegen.load()


def test_the_samples_of_commands() -> None:
    ms = _generator()
    bat = sr.scan(ms.command_steps_bat().decode("cp1252"), sr.BAT)
    assert {"cmd_defender_off", "cmd_hidden_user", "cmd_admin_account", "cmd_task_loose", "cmd_exfil", "cmd_tunnel", "cmd_recovery_off",
            "cmd_clear_security_log", "cmd_ransom_note"} <= {h["rule"] for h in bat if h["severity"] == "high"}
    assert sr.risk_escalation(bat)["severity"] == "high"
    sh = sr.scan(ms.server_steps_sh().decode(), sr.GEN)
    assert {"sh_download_run", "sh_raw_ip_download", "sh_ssh_keys", "sh_preload", "sh_hide_process", "sh_credentials", "sh_exfil", "sh_miner",
            "sh_history_off", "sh_security_off", "sh_logs_wiped"} <= {h["rule"] for h in sh if h["severity"] == "high"}


def test_an_ordinary_maintenance_script_is_not_an_attack() -> None:
    hits = sr.scan(_generator().admin_maintenance_ps1().decode(), sr.PS)
    assert not [h for h in hits if h["severity"] == "high"]
    chain = sr.risk_escalation(hits)
    assert chain is None or chain["severity"] != "high"
