"""macOS installer packages (``.pkg``: a XAR archive). What matters in one is what runs while it installs:
its ``Scripts`` (a gzip'd cpio archive) carries ``preinstall`` / ``postinstall`` (and the old ``preflight`` /
``postflight``…), run by the Installer as root before and after the ``Payload`` is copied. Droppers for Mac put
their download-and-run there. The scripts themselves are analysed as children (shell, AppleScript…); this
says that they are install-time scripts and what the package declares."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

INSTALL_SCRIPTS = {"preinstall", "postinstall", "preflight", "postflight", "preupgrade", "postupgrade",
                   "install_check", "volume_check"}


def _base(name: str) -> str:
    return Path(name.replace("\\", "/")).name.lower()


def findings(entries: list[tuple[str, str | None]], where: str, container: str = "") -> list[dict[str, Any]]:
    """Findings for an archive's entries (``(name inside it, local file)``): the install-time scripts of a
    package's ``Scripts`` archive, and a package's ``PackageInfo`` / ``Distribution`` declarations."""
    out: list[dict[str, Any]] = []
    scripts = sorted({_base(n) for n, _f in entries if _base(n) in INSTALL_SCRIPTS})
    in_pkg = container.lower().startswith("scripts") or any(_base(n) == "packageinfo" for n, _f in entries)
    if scripts and in_pkg:
        out.append({"tool": "macpkg", "rule": "pkg_install_scripts", "severity": "medium",
                    "detail": "macOS installer package runs script(s) as root while it installs: "
                              + ", ".join(scripts) + " (what they do is analysed with each script)",
                    "location": where, "evidence": ", ".join(scripts), "attack": "T1546.016"})
    for n, f in entries:
        if _base(n) not in ("packageinfo", "distribution") or not f:
            continue
        try:
            text = Path(f).read_text("utf-8", "replace")[:200_000]
        except OSError:
            continue
        ident = re.search(r'identifier="([^"]+)"', text)
        loc = re.search(r'install-location="([^"]+)"', text)
        js = re.search(r"<script\b[^>]*>(.*?)</script>", text, re.DOTALL | re.IGNORECASE)
        if js and re.search(r"system\.run|system\.runOnce|\.run\(|runShell", js.group(1)):
            out.append({"tool": "macpkg", "rule": "pkg_distribution_script", "severity": "high",
                        "detail": "the installer's Distribution file runs commands from its JavaScript "
                                  "(system.run) when the package is opened, before anything is installed",
                        "location": where, "evidence": js.group(1).strip()[:400], "attack": "T1059.007"})
        if ident or loc:
            out.append({"tool": "macpkg", "rule": "pkg_info", "severity": "info",
                        "detail": "macOS package " + (f"'{ident.group(1)}'" if ident else "")
                                  + (f", installs to {loc.group(1)}" if loc else ""),
                        "location": where, "evidence": ""})
    return out
