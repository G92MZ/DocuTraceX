"""What each Windows API is used for, from capa's rules: read, kept, refreshed, and used to score functions."""

from __future__ import annotations

import io
import json
import zipfile
from pathlib import Path

import pytest

from docutracex import capaapis
from docutracex.codeanalysis import priority

RULE = """# generated
rule:
  meta:
    name: {name}
    namespace: {ns}
    scopes:
      static: function
  features:
    - or:
{apis}
      - string: /api: NotAnApi/
"""


def rule(ns: str, *apis: str) -> str:
    return RULE.format(name=ns.rsplit("/", 1)[-1], ns=ns, apis="\n".join(f"      - api: {a}" for a in apis))


@pytest.fixture
def tools(tmp_path, monkeypatch):
    monkeypatch.setattr(capaapis.settings.__class__, "tools_dir", tmp_path, raising=False)
    monkeypatch.setattr(capaapis, "path", lambda: tmp_path / "capa-apis" / "apis.json")
    monkeypatch.setattr(capaapis, "_installed_rules", lambda: tmp_path / "capa-rules")
    monkeypatch.setattr(capaapis, "MIN_APIS", 2)
    monkeypatch.setattr(capaapis, "_cache", {"mtime": None, "apis": None})
    return tmp_path


def test_rules_become_categories() -> None:
    got = capaapis.parse([
        rule("collection/keylog", "user32.GetAsyncKeyState", "user32.GetForegroundWindow = the window in front"),
        rule("host-interaction/process/dump", "dbghelp.MiniDumpWriteDump"),
        rule("data-manipulation/encryption/dpapi", "crypt32.CryptUnprotectData"),
        rule("data-manipulation/encryption/aes", "CryptEncrypt"),
        rule("host-interaction/console", "SetConsoleCursorPosition"),
        "rule:\n  meta:\n    name: a library rule\n  features:\n    - api: CreateFile\n"])
    assert got == {"getasynckeystate": ["capture"], "minidumpwritedump": ["credentials"],
                   "cryptunprotectdata": ["credentials"], "cryptencrypt": ["crypto"]}


@pytest.mark.parametrize(("name", "want"), [
    ("kernel32.CreateFileW", "createfile"), ("SetWindowsHookExA", "setwindowshookex"), ("DnsQuery_W", "dnsquery_w"),
    ("LoadLibraryA", "loadlibrary"), ("CopyFile2", "copyfile2"), ("WSARecv", "wsarecv"), ("DATA", "data")])
def test_names_are_compared_without_their_suffix(name, want) -> None:
    assert capaapis.bare(name) == want


def test_every_category_named_here_exists_in_the_code_tab() -> None:
    assert set(capaapis.NAMESPACES.values()) <= set(priority.CATEGORIES)
    assert all(a == a.lower() for a in capaapis.COMMON)


def test_weekly_copy_then_installed_rules_then_nothing(tools) -> None:
    assert capaapis.apis() == {} and capaapis.status()["source"] == "builtin" and capaapis.stale()
    rules = tools / "capa-rules" / "collection"
    rules.mkdir(parents=True)
    (rules / "a.yml").write_text(rule("collection/screenshot", "BitBlt", "GetDIBits"))
    assert capaapis.categories("gdi32.BitBlt") == ["capture"] and capaapis.status()["source"] == "installed"
    capaapis.path().parent.mkdir()
    capaapis.path().write_text(json.dumps({"one": ["network"], "two": ["exec"]}))
    assert capaapis.categories("OneW") == ["network"] and capaapis.status()["source"] == "capa-rules" and not capaapis.stale()
    capaapis.path().write_text('{"one": "network", "two": 3}')               # damaged: not used
    capaapis._cache["mtime"] = None
    assert capaapis.categories("BitBlt") == ["capture"]


def _zip(*rules: str) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for i, r in enumerate(rules):
            z.writestr(f"capa-rules-master/x/{i}.yml", r)
        z.writestr("capa-rules-master/.github/x.yml", rule("collection/keylog", "NotARule"))
    return b.getvalue()


def test_a_bad_download_keeps_the_old_copy(tools, monkeypatch) -> None:
    from docutracex import mailintel
    body = {"now": _zip(rule("collection/keylog", "GetAsyncKeyState", "GetRawInputData"))}

    class Opener:
        def open(self, _req, timeout):
            return io.BytesIO(body["now"])
    monkeypatch.setattr(mailintel, "_routes", lambda _x: [("direct", Opener())])
    assert capaapis.download()["apis"] == 2
    kept = capaapis.path().read_text()
    for bad in (b"not a zip", _zip(rule("collection/keylog", "GetAsyncKeyState"))):
        body["now"] = bad
        with pytest.raises(ConnectionError):
            capaapis.download()
        assert capaapis.path().read_text() == kept


def test_functions_score_with_the_catalogue(tools, monkeypatch) -> None:
    fn = {"name": "fcn.1", "size": 100}
    call = ["imp.ADVAPI32.dll_SomeNewSecretApiW"]
    assert priority.score(fn, call, [], "native")[2] == []
    capaapis.path().parent.mkdir()
    capaapis.path().write_text(json.dumps({"somenewsecretapi": ["credentials"], "recvthing": ["network"]}))
    pts, reasons, cats = priority.score(fn, call, [], "native")
    assert cats == ["credentials"] and pts == 45 and "credentials and secrets: imp.ADVAPI32.dll_SomeNewSecretApiW" in reasons
    assert priority.api_categories("SomeNewSecretApiA") == ["credentials"]
    assert priority.score(fn, ["sub_somenewsecretapi"], [], "native")[2] == []            # not an import


def test_the_built_in_list_covers_the_new_categories(tools) -> None:
    for api, cat in (("USER32.dll_SetWindowsHookExW", "capture"), ("dbghelp.dll_MiniDumpWriteDump", "credentials"),
                     ("ADVAPI32.dll_AdjustTokenPrivileges", "privileges"), ("ntdll.dll_NtQueryInformationProcess", "antianalysis")):
        assert cat in priority.score({"name": "f"}, [f"imp.{api}"], [], "native")[2]
    assert "antianalysis" not in priority.score({"name": "f"}, ["imp.KERNEL32.dll_IsDebuggerPresent"], [], "native")[2]


def test_the_sample_tells_what_its_functions_do(tools) -> None:
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import make_samples as ms
    from docutracex import codeanalysis as ca
    if not ca.available():
        pytest.skip("Rizin + rz-ghidra not provisioned")
    p = tools / "factura.exe"
    p.write_bytes(ms.code_samples()["code/sample_code_apis.exe"])
    out = tools / "o.json"
    ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tools / "lock")
    fns = json.loads(out.read_text())["functions"]
    assert [f["categories"] for f in fns] == [["credentials"], ["capture"], ["privileges"], ["antianalysis"], [], []]
