"""A pinned tool installed at another version than the pin is replaced on start, and never lost."""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import setup_portable_python as sp  # noqa: E402


@pytest.fixture
def tool(tmp_path, monkeypatch):
    """One tool, installed at 1.0 with no note; ``tool["result"]`` is what its next install does."""
    d = tmp_path / "node"
    d.mkdir()
    (d / "node.exe").write_text("1.0")
    t = {"name": "node", "dir": d, "version": "2.0", "before": "1.0", "calls": 0, "result": "2.0",
         "ok": lambda: (d / "node.exe").is_file()}

    def install() -> bool:
        t["calls"] += 1
        if t["result"] is None:
            return False
        if isinstance(t["result"], BaseException):
            raise t["result"]
        d.mkdir(exist_ok=True)
        (d / "node.exe").write_text(t["result"])
        return True
    t["install"] = install
    monkeypatch.setattr(sp, "TOOLS", tmp_path)
    monkeypatch.setattr(sp, "pinned_tools", lambda: [t])
    return t


def test_an_older_version_is_replaced_once(tool) -> None:
    sp._refresh_pinned()
    assert (tool["dir"] / "node.exe").read_text() == "2.0" and sp.installed_version(tool) == "2.0"
    assert not tool["dir"].with_name("node.old").exists()
    sp._refresh_pinned()
    assert tool["calls"] == 1


@pytest.mark.parametrize("result", [None, OSError("no network"), SystemExit("stop")])
def test_the_installed_one_stays_when_the_new_one_fails(tool, result) -> None:
    tool["result"] = result
    sp._refresh_pinned()
    assert (tool["dir"] / "node.exe").read_text() == "1.0" and sp.installed_version(tool) == "1.0"
    assert not tool["dir"].with_name("node.old").exists() and sp._marked("node-update")
    sp._refresh_pinned()                                # not again until the next version of the app
    assert tool["calls"] == 1


def test_an_update_cut_half_way_is_undone_and_done_again(tool) -> None:
    tool["dir"].rename(tool["dir"].with_name("node.old"))
    sp._refresh_pinned()
    assert (tool["dir"] / "node.exe").read_text() == "2.0" and not tool["dir"].with_name("node.old").exists()


def test_a_missing_tool_is_not_an_update_and_a_new_install_is_noted(tool) -> None:
    (tool["dir"] / "node.exe").unlink()
    sp._refresh_pinned()
    assert tool["calls"] == 0
    with sp._noting_versions():
        tool["install"]()
    assert sp.installed_version(tool) == "2.0"


def test_a_tool_that_was_there_is_not_noted_as_new(tool) -> None:
    with sp._noting_versions():
        pass
    assert sp.installed_version(tool) == "1.0"


def test_the_table_and_the_dynamic_image_agree_with_the_pins() -> None:
    tools = {t["name"]: t for t in sp.pinned_tools()}
    assert len(tools) == 8 and all(t["version"] and t["before"] and t["dir"].parent == sp.TOOLS for t in tools.values())
    sh = (ROOT / "docutracex" / "dynamic" / "prepare_dtx.sh").read_text(encoding="utf-8")
    pin = dict(re.findall(r"^([A-Z0-9_]+)=([\w.]+)", sh, re.M))
    assert pin["PWSH"] == sp.PWSH_VERSION and pin["BOXJS"] == sp.BOXJS_VERSION
    assert pin["PWSH_SHA256_X64"] == sp.PINNED_SHA256[f"powershell-{sp.PWSH_VERSION}-linux-x64.tar.gz"]
    assert pin["PWSH_SHA256_ARM64"] == sp.PINNED_SHA256[f"powershell-{sp.PWSH_VERSION}-linux-arm64.tar.gz"]
    assert sp.SEVENZIP_VERSION.replace(".", "") in sp.SEVENZIP_URL and sp.SEVENZIP_VERSION in sp.SEVENZIP_URL
