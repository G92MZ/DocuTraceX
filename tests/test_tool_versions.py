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
    assert len(tools) == 13 and all(t["version"] and t["before"] and t["dir"].parent == sp.TOOLS for t in tools.values())
    sh = (ROOT / "docutracex" / "dynamic" / "prepare_dtx.sh").read_text(encoding="utf-8")
    pin = dict(re.findall(r"^([A-Z0-9_]+)=([\w.]+)", sh, re.M))
    assert pin["PWSH"] == sp.PWSH_VERSION and pin["BOXJS"] == sp.BOXJS_VERSION
    assert pin["PWSH_SHA256_X64"] == sp.PINNED_SHA256[f"powershell-{sp.PWSH_VERSION}-linux-x64.tar.gz"]
    assert pin["PWSH_SHA256_ARM64"] == sp.PINNED_SHA256[f"powershell-{sp.PWSH_VERSION}-linux-arm64.tar.gz"]
    assert sp.JRE_VER.replace("_", "+") == sp.JRE_TAG.removeprefix("jdk-")
    assert sp.CAPA_RULES_URL.endswith(f"/v{tools['capa']['version']}.zip")          # the rules of that capa
    assert sp.SEVENZIP_VERSION.replace(".", "") in sp.SEVENZIP_URL and sp.SEVENZIP_VERSION in sp.SEVENZIP_URL


def _library(tmp_path, monkeypatch, *, pip_ok: bool, rules_ok: bool = True):
    """capa 1.0 in a portable Python, with its rules; pip and the rules' download do what they are told."""
    py = tmp_path / "python"
    site = py / "Lib" / "site-packages"
    (site / "flare_capa-1.0.dist-info").mkdir(parents=True)
    rules = tmp_path / "capa-rules"
    rules.mkdir()
    (rules / "r.yml").write_text("old")
    monkeypatch.setattr(sp, "TOOLS", tmp_path)
    monkeypatch.setattr(sp, "CAPA_RULES_DIR", rules)
    monkeypatch.setattr(sp, "CAPA_LIB", "flare-capa==2.0")
    monkeypatch.setattr(sp, "_portable_present", lambda: True)
    monkeypatch.setattr(sp, "_portable_python", lambda: py / "python.exe")

    def pip(*_args):
        if pip_ok:
            (site / "flare_capa-1.0.dist-info").rename(site / "flare_capa-2.0.dist-info")
        return pip_ok

    def new_rules():
        if rules_ok:
            rules.mkdir()
            (rules / "r.yml").write_text("new")
        return rules_ok
    monkeypatch.setattr(sp, "_pip_portable", pip)
    monkeypatch.setattr(sp, "install_capa_rules", new_rules)
    monkeypatch.setattr(sp, "_capa_ok", lambda: True)
    tool = next(t for t in sp.pinned_tools() if t["name"] == "capa")
    monkeypatch.setattr(sp, "pinned_tools", lambda: [tool])
    return tool, rules


def test_a_library_and_its_rules_are_updated_together(tmp_path, monkeypatch) -> None:
    tool, rules = _library(tmp_path, monkeypatch, pip_ok=True)
    assert sp.installed_version(tool) == "1.0"
    sp._refresh_pinned()
    assert sp.installed_version(tool) == "2.0" and (rules / "r.yml").read_text() == "new"
    assert not rules.with_name("capa-rules.old").exists() and not (rules / sp.VERSION_NOTE).exists()


@pytest.mark.parametrize(("pip_ok", "rules_ok"), [(False, True), (True, False)])
def test_the_old_rules_stay_with_the_old_library(tmp_path, monkeypatch, pip_ok, rules_ok) -> None:
    tool, rules = _library(tmp_path, monkeypatch, pip_ok=pip_ok, rules_ok=rules_ok)
    sp._refresh_pinned()
    assert sp.installed_version(tool) == "1.0" and (rules / "r.yml").read_text() == "old" and sp._marked("capa-update")


def test_the_image_checks_expect_what_the_script_installs() -> None:
    import tool_updates as tu

    from docutracex.dynamic import hardening as h
    img = tu.image_pins((ROOT / "docutracex/dynamic/prepare_dtx.sh").read_text(encoding="utf-8"))
    assert (h.PINNED["speakeasy-emulator"], h.PINNED["qiling"]) == (img["SPEAKEASY"], img["QILING"])
    got = {k: h.XPINNED[k][1] for k in ("box-js", "pwsh", "box-ps", "lupa", "stpyv8")}
    assert got == {"box-js": img["BOXJS"], "pwsh": img["PWSH"], "box-ps": img["BOXPS_COMMIT"], "lupa": img["LUPA"], "stpyv8": img["STPYV8"]}


def test_a_platform_without_the_new_java_keeps_the_older_one(monkeypatch) -> None:
    monkeypatch.setattr(sp, "_jre_platform", lambda: ("windows", "aarch64"))
    assert sp._jre_pin()[1] == "21.0.12_8" == next(t for t in sp.pinned_tools() if t["name"] == "jre")["version"]
    monkeypatch.setattr(sp, "_jre_platform", lambda: ("windows", "x86_64"))
    assert sp._jre_pin() == (sp.JRE_TAG, sp.JRE_VER)
