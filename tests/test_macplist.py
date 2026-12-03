"""macOS plists in archives: launchd persistence, hidden apps, an app whose executable is a script."""
from __future__ import annotations

import io
import plistlib
import zipfile
from pathlib import Path

from docutracex import macplist

ROOT = Path(__file__).resolve().parent.parent


def _entries(tmp: Path, files: dict[str, bytes]) -> list[tuple[str, str]]:
    out = []
    for n, b in files.items():
        p = tmp / n
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b)
        out.append((n, str(p)))
    return out


def test_sample(tmp_path: Path) -> None:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        data = z.read("archives/sample_macos_app_launchagent.zip", pwd=b"infected")
    inner = zipfile.ZipFile(io.BytesIO(data))
    ents = _entries(tmp_path, {n: inner.read(n) for n in inner.namelist()})
    rules = {f["rule"]: f for f in macplist.findings(ents, "nested:s.zip")}
    assert rules["macos_launch_persistence"]["severity"] == "high"
    assert "factura-sync.example.net/agent.sh" in rules["macos_launch_persistence"]["evidence"]
    assert rules["macos_launch_persistence"]["attack"] == "T1543.001"
    assert rules["macos_app_script_executable"]["severity"] == "high"
    assert {"macos_app_hidden", "macos_app_info"} <= set(rules)


def test_daemon_benign_and_real_app(tmp_path: Path) -> None:
    daemon = plistlib.dumps({"Label": "x.helper", "ProgramArguments": ["/usr/local/bin/helper"], "RunAtLoad": True})
    info = plistlib.dumps({"CFBundleExecutable": "App", "CFBundleIdentifier": "x.app"}, fmt=plistlib.FMT_BINARY)
    ents = _entries(tmp_path, {"Library/LaunchDaemons/x.helper.plist": daemon,
                               "App.app/Contents/Info.plist": info,
                               "App.app/Contents/MacOS/App": b"\xcf\xfa\xed\xfe" + b"\x00" * 60,
                               "notes.plist": plistlib.dumps({"a": 1}), "broken.plist": b"<plist>nope"})
    got = {f["rule"]: f for f in macplist.findings(ents, "w")}
    assert got["macos_launch_persistence"]["attack"] == "T1543.004" and "as root" in got["macos_launch_persistence"]["detail"]
    assert "macos_app_script_executable" not in got and "macos_app_hidden" not in got   # a real Mach-O, visible
    assert set(got) == {"macos_launch_persistence", "macos_app_info"}
