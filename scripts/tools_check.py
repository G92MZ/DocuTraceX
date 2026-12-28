#!/usr/bin/env python3
"""The pinned tools, installed for real: what each one says its version is must be the pin. Then an install at an
older version is replaced on start. Run on a clean checkout (GitHub does, when a pin or the installer changes)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

import setup_portable_python as sp


def said(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=120)
    m = re.search(r"\d+\.\d+(?:\.\d+)*", r.stdout or r.stderr or "")
    return m.group(0) if m else ""


def check() -> list[str]:
    bad = []
    for name, exe, pin in (("Node.js", sp.node_executable(), sp.NODE_VERSION),
                           ("PowerShell", sp.pwsh_executable(), sp.PWSH_VERSION),
                           ("Kuna", sp._kuna_exe(), sp.KUNA_VERSION),
                           ("7-Zip", sp.SEVENZIP_DIR / "7z.exe" if sys.platform.startswith("win") else None, sp.SEVENZIP_VERSION)):
        if exe is None and name == "7-Zip":
            continue                                        # provisioned on Windows only
        got = said([str(exe)] + ([] if name == "7-Zip" else ["--version"])) if exe else "not installed"
        print(f"{'ok ' if got == pin else 'BAD'} {name}: {got} (pinned {pin})")
        if got != pin:
            bad.append(name)
    return bad


def use() -> list[str]:
    """ILSpy, CFR and ViperMonkey do their work on a sample: a new version can install well and not run."""
    bad = []
    with tempfile.TemporaryDirectory() as td, zipfile.ZipFile(Path(__file__).resolve().parent.parent / "samples/samples.zip") as z:
        exe = z.extract("dotnet/sample_dotnet_decompile.exe", td, pwd=b"infected")
        r = subprocess.run([str(sp._dotnet_exe()), str(sp._ilspy_dll()), "--disable-updatecheck", "-t", "InvoiceSyncAgent.Agent",
                            "--ignore-decompilation-errors", exe], capture_output=True, text=True, timeout=120)
        if r.returncode or "DownloadData" not in r.stdout:
            bad.append(f"ILSpy does not decompile (exit {r.returncode}: {(r.stderr or r.stdout).strip()[-300:]})")
        # these machines have a Java of their own: DocuTraceX must bring, and use, the one of tools/jre/
        java, jar = sp._java(), z.extract("java/sample_java_dropper.jar", td, pwd=b"infected")
        if java is None or sp.JRE_DIR not in java.parents:
            bad.append(f"the Java in use is not the one of tools/jre/ ({java})")
        else:
            r = subprocess.run([str(java), "-jar", str(next(sp.CFR_DIR.glob("cfr*.jar"))), jar], capture_output=True, text=True,
                               errors="replace", timeout=120)
            if r.returncode or "getRuntime" not in r.stdout:
                bad.append(f"CFR does not decompile (exit {r.returncode}: {(r.stderr or r.stdout).strip()[-300:]})")
        doc = Path(z.extract("excel/sample.xlsm", td, pwd=b"infected"))
        launcher, out = Path(td) / "launch.py", Path(td) / "out.json"
        shutil.copyfile(Path(__file__).resolve().parent.parent / "docutracex/parsers/_vmonkey_launch.py", launcher)
        out.write_text("{}", encoding="utf-8")
        r = subprocess.run([str(sp.pypy_executable()), str(launcher), "-s", "-c", "-t", "2", "-l", "warning", "-o", str(out),
                            doc.as_posix()], capture_output=True, text=True, errors="replace", timeout=240, cwd=td,
                           env={**os.environ, "DTX_VM_TMP": str(Path(td) / "tmp")})
        if not json.loads(out.read_text(encoding="utf-8", errors="replace")).get("actions"):
            bad.append(f"ViperMonkey emulates nothing (exit {r.returncode}: {r.stderr.strip()[-300:]})")
    print("in use:", bad or "ILSpy, CFR and ViperMonkey work")
    return bad


def main() -> int:
    parts = ["boxjs", "boxps", "kuna", "ilspy", "vipermonkey", "cfr"] + (["7zip"] if sys.platform.startswith("win") else [])
    failed = [p for p in parts if not sp.install_component(p)]
    bad = check()
    # an older install: its note says so, and its program is not the pinned one
    tools = [t for t in sp.pinned_tools() if t["name"] in ("node", "pwsh", "7zip", "jre", "boxjs", "ilspy", "pypy") and t["ok"]()]
    for t in tools:
        (t["dir"] / sp.VERSION_NOTE).write_text("0.1", encoding="utf-8")
        (t["dir"] / "of-the-old-version.txt").write_text("x", encoding="utf-8")
    sp._refresh_pinned()
    for t in tools:
        if (t["dir"] / "of-the-old-version.txt").exists() or sp.installed_version(t) != t["version"]:
            bad.append(f"{t['name']} was not replaced")
    bad += check() + use()
    print("failed to install:", failed or "none", "| wrong:", bad or "none")
    return 1 if failed or bad else 0


if __name__ == "__main__":
    sys.exit(main())
