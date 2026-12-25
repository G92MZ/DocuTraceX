"""The pull request that changes a pin by itself: only with every hash, only when the release has some days."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import setup_portable_python as sp
import tool_bump as tb

TODAY = dt.date(2027, 1, 18)
SETUP = (ROOT / "scripts/setup_portable_python.py").read_text(encoding="utf-8")
CHECKS = (ROOT / "docutracex/dynamic/hardening.py").read_text(encoding="utf-8")
IMAGE = (ROOT / "docutracex/dynamic/prepare_dtx.sh").read_text(encoding="utf-8")


def sha(x: str) -> str:
    return hashlib.sha256(x.encode()).hexdigest()


def node_hashes(v: str) -> dict[str, str]:
    return {f: sha(f) for f in (f"node-v{v}-{p}" for p in (
        "win-x64.zip", "win-arm64.zip", "darwin-x64.tar.gz", "darwin-arm64.tar.gz", "linux-x64.tar.xz", "linux-arm64.tar.xz"))}


def pwsh_hashes(v: str) -> dict[str, str]:
    return {f: sha(f) for f in [f"PowerShell-{v}-win-{a}.zip" for a in ("x64", "arm64")]
            + [f"powershell-{v}-{o}-{a}.tar.gz" for o in ("osx", "linux") for a in ("x64", "arm64")]}


def pins(setup: str) -> dict:
    ns: dict = {}
    for var in ("NODE_VERSION", "PWSH_VERSION", "SEVENZIP_VERSION", "SEVENZIP_URL", "SEVENZIP_SHA256"):
        ns[var] = re.search(rf'^{var} = "([^"]+)"', setup, re.MULTILINE).group(1)
    ns["sha"] = dict(re.findall(r'"((?:node|[Pp]ower[Ss]hell)-[^"\n]+)": "([0-9a-f]{64})"', setup))
    return ns


def test_node_and_powershell_change_their_six_hashes_and_the_image() -> None:
    s, i, c = tb.change("Node.js", sp.NODE_VERSION, "22.99.0", node_hashes("22.99.0"), SETUP, IMAGE, CHECKS)
    s, i, c = tb.change("PowerShell", sp.PWSH_VERSION, "7.4.99", pwsh_hashes("7.4.99"), s, i, c)
    assert '("PowerShell", "7.4.99")' in c
    p = pins(s)
    assert (p["NODE_VERSION"], p["PWSH_VERSION"]) == ("22.99.0", "7.4.99")
    assert p["sha"] == {**node_hashes("22.99.0"), **pwsh_hashes("7.4.99")}
    assert "\nPWSH=7.4.99\n" in i and f"PWSH_SHA256_X64={sha('powershell-7.4.99-linux-x64.tar.gz')}\n" in i
    assert f"PWSH_SHA256_ARM64={sha('powershell-7.4.99-linux-arm64.tar.gz')}\n" in i
    compile(s, "setup", "exec")
    assert s.count('"before": "22.11.0"') == 1                     # what an old install without a note holds: never changes


def test_7zip_changes_its_address_and_hash() -> None:
    s, i, c = tb.change("7-Zip", sp.SEVENZIP_VERSION, "27.01", {"7z2701-x64.msi": "ab" * 32}, SETUP, IMAGE, CHECKS)
    p = pins(s)
    assert p["SEVENZIP_VERSION"] == "27.01" and p["SEVENZIP_URL"].endswith("/27.01/7z2701-x64.msi")
    assert p["SEVENZIP_SHA256"] == "ab" * 32 and i == IMAGE and c == CHECKS


def test_nothing_is_changed_without_every_hash() -> None:
    some = node_hashes("22.99.0")
    some.popitem()
    with pytest.raises(KeyError):
        tb.change("Node.js", sp.NODE_VERSION, "22.99.0", some, SETUP, IMAGE, CHECKS)
    with pytest.raises(ValueError):
        tb.change("Node.js", "1.2.3", "22.99.0", node_hashes("22.99.0"), SETUP, IMAGE, CHECKS)


def test_hash_lists_as_they_are_published() -> None:
    h = "AB" * 32
    assert tb.hash_list(f"{h} *a.zip\r\nnot a line\n{h}  ./b.tgz\n".encode("utf-16")) == {"a.zip": h.lower(), "b.tgz": h.lower()}
    assert tb.hash_list(f"{h.lower()}  a.zip\n".encode()) == {"a.zip": h.lower()}


def _look(rows):
    last = {"Node.js": "22.99.0", "7-Zip": "27.01"}
    return [{**r, "last": last[r["name"]]} for r in rows if r["name"] in last], ["PowerShell (OSError)"]


def _get(day: str, msi: bytes = b"msi", digest: str | None = None):
    def get(url: str) -> bytes:
        if url.endswith("index.json"):
            return json.dumps([{"version": "v22.99.0", "date": day}]).encode()
        if url.endswith("SHASUMS256.txt"):
            return "".join(f"{h}  {f}\n" for f, h in node_hashes("22.99.0").items()).encode()
        if "api.github.com" in url:
            return json.dumps({"published_at": "2026-12-01T00:00:00Z", "assets": [
                {"name": "7z2701-x64.msi", "digest": "sha256:" + (digest or hashlib.sha256(msi).hexdigest())}]}).encode()
        return msi
    return get


def test_a_release_waits_until_it_has_some_days() -> None:
    done, wait = tb.wanted(TODAY, _look, _get("2027-01-15"))
    assert [d["name"] for d in done] == ["7-Zip"]
    assert any("3 day(s) ago" in w for w in wait) and any("PowerShell" in w for w in wait)
    done, _ = tb.wanted(TODAY, _look, _get("2027-01-11"))
    assert [d["name"] for d in done] == ["Node.js", "7-Zip"]


def test_a_file_that_is_not_the_published_one_is_left() -> None:
    done, wait = tb.wanted(TODAY, _look, _get("2027-01-01", digest="0" * 64))
    assert [d["name"] for d in done] == ["Node.js"] and any("not the one GitHub gives" in w for w in wait)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    for f, text in (("scripts/setup_portable_python.py", SETUP), ("docutracex/dynamic/prepare_dtx.sh", IMAGE),
                    ("docutracex/dynamic/hardening.py", CHECKS),
                    ("CHANGELOG.md", "# Changelog\n\n## 1.2.3 — 2027-01-01 (#9)\n\n**x**\n"), ("VERSION", "1.2.3")):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text(text, encoding="utf-8")
    monkeypatch.setattr(tb, "ROOT", tmp_path)
    monkeypatch.setattr(tb.apply, "__defaults__", (tmp_path, "PR"))
    return tmp_path


def _calls(monkeypatch, listed, create="https://github.com/x/y/pull/77"):
    calls: list = []

    def run(*cmd, text=None):
        calls.append(cmd)
        if cmd[:3] == ("gh", "pr", "list"):
            return json.dumps(listed)
        if cmd[:3] == ("gh", "pr", "create"):
            if isinstance(create, BaseException):
                raise create
            return create
        return ""
    monkeypatch.setattr(tb, "run", run)
    return calls


def test_the_pull_request_is_opened_with_its_number_and_its_checks(repo, monkeypatch) -> None:
    done, _ = tb.wanted(TODAY, _look, _get("2027-01-01"))
    calls = _calls(monkeypatch, [])
    assert tb.publish(done, TODAY).startswith("#77 opened: Tools updated: Node.js 22.99.0, 7-Zip 27.01")
    assert (repo / "VERSION").read_text() == "1.2.4"
    log = (repo / "CHANGELOG.md").read_text()
    assert log.index("## 1.2.4 — 2027-01-18 (#77)") < log.index("## 1.2.3") and "(#PR)" not in log
    assert [c[3] for c in calls if c[:3] == ("gh", "workflow", "run")] == list(tb.CHECKS)
    assert all((ROOT / ".github/workflows" / w).is_file() for w in tb.CHECKS)
    assert not any(c[:3] == ("gh", "pr", "merge") for c in calls)                   # merging is the owner's


def test_the_open_one_is_left_or_renewed(repo, monkeypatch) -> None:
    done, _ = tb.wanted(TODAY, _look, _get("2027-01-01"))
    pr = {"number": 50, "title": "Tools updated: Node.js 22.99.0, 7-Zip 27.01", "mergeable": "MERGEABLE", "isCrossRepository": False}
    calls = _calls(monkeypatch, [pr])
    assert "already open" in tb.publish(done, TODAY) and len(calls) == 1
    calls = _calls(monkeypatch, [{**pr, "mergeable": "CONFLICTING"}])
    assert tb.publish(done, TODAY).startswith("#50 renewed") and not any(c[:3] == ("gh", "pr", "create") for c in calls)
    assert "(#50)" in (repo / "CHANGELOG.md").read_text()
    calls = _calls(monkeypatch, [{**pr, "isCrossRepository": True}])                 # a fork's branch of the same name
    for f, text in (("VERSION", "1.2.3"), ("scripts/setup_portable_python.py", SETUP)):
        (repo / f).write_text(text, encoding="utf-8")
    assert tb.publish(done, TODAY).startswith("#77 opened")


def test_the_missing_permission_is_told(repo, monkeypatch) -> None:
    done, _ = tb.wanted(TODAY, _look, _get("2027-01-01"))
    _calls(monkeypatch, [], SystemExit("gh pr create: GitHub Actions is not permitted to create or approve pull requests"))
    with pytest.raises(SystemExit, match="Settings → Actions → General"):
        tb.publish(done, TODAY)
