"""The rules of the network checks, of the .NET analysis and of the native code: what is ordinary is said, but not as a warning."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms  # noqa: E402

from docutracex import dotnet, netcheck  # noqa: E402
from docutracex.codeanalysis import capabilities as caps  # noqa: E402
from docutracex.netcheck import page  # noqa: E402
from docutracex.parsers import command_rules, pe  # noqa: E402
from docutracex.resolve import report  # noqa: E402


def _page(html: str, url: str) -> dict[str, str]:
    return {f["rule"]: f["severity"] for f in page.findings(page.parse(html, url), url, "x")}


LOGIN = '<form method="post" action="{}"><input type="email" name="user"><input type="password" name="pw"></form>'


# --- network checks ----------------------------------------------------------------------
@pytest.mark.parametrize("url, head, action, want", [
    ("https://tienda.example/login", "<title>Tienda</title><p>Your account</p>", "/in", {"web_credential_form": "medium"}),
    ("https://tienda.example/login", "<title>Tienda</title><p>Your account</p>", "https://collect.example/p", {"web_credential_form": "high"}),
    ("https://www.tienda.example/login", "<title>Tienda</title>", "https://id.tienda.example/in", {"web_credential_form": "medium"}),
    ("http://tienda.example/login", "<title>Tienda</title><p>Your account</p>", "/in", {"web_credential_form": "high"}),
    ("https://cuenta.example/", "<title>Microsoft 365</title><p>Sign in</p>", "/in", {"web_credential_form": "high", "web_brand_impersonation": "high"}),
    # the button of an identity provider is not a disguise
    ("https://tienda.example/login", "<title>Tienda</title><p>Sign in with Google</p>", "/in", {"web_credential_form": "medium", "web_brand_mention": "low"}),
])
def test_a_password_form_is_judged_by_its_name_and_where_it_sends(url, head, action, want) -> None:
    assert _page(f"<html><head>{head}</head><body>{LOGIN.format(action)}</body></html>", url) == want


def _view(url: str, text: str, forms: int = 0, status: int = 200) -> dict:
    return {"status": status, "final_url": url, "page": {"title": "t", "text": text, "forms": [{}] * forms}}


@pytest.mark.parametrize("mobile, want", [
    (_view("https://m.tienda.example/", "the same words of the shop window, all of them"), None),
    (_view("https://www.tienda.example/", "menu search basket"), "low"),
    (_view("https://otra.example/", "the same words of the shop window, all of them"), "medium"),
    (_view("https://www.tienda.example/", "the same words of the shop window, all of them", forms=1), "medium"),
])
def test_cloaking_needs_more_than_a_mobile_version(mobile, want) -> None:
    got = netcheck._cloaking(_view("https://www.tienda.example/", "the same words of the shop window, all of them"), mobile, "x")
    assert [f["severity"] for f in got] == ([want] if want else [])        # another host of the same site says nothing


# --- .NET --------------------------------------------------------------------------------
def test_an_assembly_loaded_from_memory_is_told_from_one_loaded_by_name() -> None:
    def severity(data: bytes) -> str:
        return next(f["severity"] for f in dotnet._findings({"label": "x", "result": dotnet.parse(data)}) if f["rule"] == "dotnet:assembly_load")
    assert severity(ms.dotnet_loader_exe()) == "medium" and severity(ms.dotnet_obfuscated_names_exe()) == "low"


def test_merged_libraries_are_not_an_obfuscator() -> None:
    r = {"obfuscators": [{"name": "ILMerge / ILRepack", "evidence": "ILRepack.List"}, {"name": "KoiVM", "evidence": "KoiVM"}]}
    assert [(f["rule"], f["severity"]) for f in dotnet._findings({"label": "x", "result": r})][1:] == [
        ("dotnet:merged_libraries", "info"), ("dotnet:obfuscator", "medium")]


def test_an_embedded_library_weighs_less_than_a_program() -> None:
    def res(library: bool) -> str:
        r = {"resources": [{"name": "a", "entries": [{"name": "b", "type": "byte[]", "size": 9, "pe": True, "library": library}]}]}
        return dotnet._findings({"label": "x", "result": r})[-1]["severity"]
    assert res(True) == "medium" and res(False) == "high"
    head = bytearray(b"MZ" + b"\0" * 126)
    head[0x3C] = 0x40
    head[0x40:0x44], head[0x56:0x58] = b"PE\0\0", (0x2022).to_bytes(2, "little")
    assert dotnet._is_dll(bytes(head)) and not dotnet._is_dll(b"MZ and then text" * 8)


def test_strings_that_anyone_can_read_were_not_decoded() -> None:
    data = b"..The value cannot be empty.." + "Another text of the resources".encode("utf-16-le")
    plain = [{"output": "The value cannot be empty"}, {"output": "Another text of the resources"}, {"output": "\x1b[32mBuild finished well\x1b[39m"}]
    assert not dotnet._really_decoded(plain, ["Build finished well"], data)
    assert dotnet._really_decoded([*plain, {"output": "http://203.0.113.47/gate"}], ["Build finished well"], data)
    assert not dotnet._really_decoded([], [], data)


# --- native and Go code ------------------------------------------------------------------
def _caps(callees: list[str], strings: list[str]) -> dict[str, str]:
    fn = {"addr": 1, "name": "main.a", "user": True, "callee_names": callees, "calls": [], "strings": [{"value": s} for s in strings]}
    return {c["id"]: c["severity"] for c in caps.analyze({"functions": [fn]}, {"edges": [], "roots": []})["capabilities"]}


@pytest.mark.parametrize("callees, strings, want", [
    (["os/exec.Command", "os/exec.(*Cmd).Run"], ["git"], {"cmd_exec": "low"}),
    (["os/exec.Command", "os/exec.(*Cmd).Run"], ["cmd.exe /c whoami"], {"cmd_exec": "medium"}),
    (["net/http.Get", "net/http.(*Client).Do"], [], {"http_c2": "low"}),
    # encrypts the files of a folder: a backup, until it leaves a note
    (["path/filepath.Walk", "crypto/aes.NewCipher"], ["backup.log"], {}),
    (["path/filepath.Walk", "crypto/aes.NewCipher"], ["How to recover files.txt", ".locked"], {"ransomware": "high"}),
    # the keys that a window reads are not a keylogger
    (["imp.USER32.dll_GetKeyState", "imp.USER32.dll_SetWindowsHookExW"], ["Edit"], {}),
    (["imp.USER32.dll_GetAsyncKeyState", "imp.USER32.dll_SetWindowsHookExW"], ["[ENTER]"], {"keylogging": "high"}),
    (["imp.KERNEL32.dll_GetTickCount", "imp.KERNEL32.dll_QueryPerformanceCounter"], [], {}),
    (["imp.USER32.dll_OpenClipboard", "imp.USER32.dll_GetClipboardData"], [], {"clipboard": "low"}),
    (["os.Open", "os.ReadFile"], ["cookies policy"], {}),
    (["os.Open", "os.ReadFile"], [r"\Google\Chrome\User Data\Default\Login Data"], {"browser_creds": "high"}),
])
def test_a_capability_needs_what_makes_it_telling(callees, strings, want) -> None:
    assert _caps(callees, strings) == want


def test_a_library_loading_its_own_dlls_is_not_its_user_resolving_apis() -> None:
    """golang.org/x/sys/windows loads its DLLs through its own functions in every Go program for Windows."""
    lib = {"addr": 1, "name": "golang.org/x/sys/windows.(*LazyDLL).Load", "user": True, "calls": [],
           "callee_names": ["golang.org/x/sys/windows.LoadLibraryEx", "golang.org/x/sys/windows.GetProcAddress"],
           "strings": [{"value": "kernel32.dll"}]}
    assert caps.analyze({"functions": [lib]}, {"edges": [], "roots": []})["capabilities"] == []
    # the same calls made by the program itself still count
    for name in ("main.resolve", "github.com/acme/loader.resolve"):
        own = dict(lib, name=name)
        assert [c["id"] for c in caps.analyze({"functions": [own]}, {"edges": [], "roots": []})["capabilities"]] == ["dynamic_api"]
    assert caps._pkg("golang.org/x/sys/windows.(*LazyProc).Find") == "golang.org/x/sys/windows"
    assert caps._pkg("syscall.LoadLibrary") == "syscall" and caps._pkg("net/http.(*Client).Do") == "net/http"


@pytest.mark.parametrize("plain, reads", [
    (b"http://update.example/a.bin", True),
    (b"Global\\SessionMutexName", True),
    (b"ABABABABABABABABABABABAB", False),          # one letter pattern: a table, no word
    (b"! # % ' ) + - / 1 3 5 7 9 ; = ?", False),   # visible, but no four letters together
    (b"         abcd           ", False),          # mostly one byte
    (b"short", False),
])
def test_a_guessed_xor_must_give_something_to_read(plain, reads) -> None:
    from docutracex.codeanalysis import crypto as ccrypto
    assert ccrypto._reads(plain) is reads


def test_every_severity_is_one_the_rest_of_the_app_knows() -> None:
    known = {"high", "medium", "low", "info"}
    assert {r["severity"] for r in caps.RULES} | {r.get("with_string", "low") for r in caps.RULES} <= known


# --- scripts and programs ----------------------------------------------------------------
@pytest.mark.parametrize("code, hit", [
    ('type a.exe > C:\\Users\\Public\\notes.txt:a.exe', True),
    ('echo x>"%TEMP%\\log.txt:hidden"', True),
    ('return["html","body"].indexOf(e(t))>=0?t.ownerDocument.body:f(t)', False),
    ('a.map(t=>t.data:b)', False),
])
def test_alternate_streams_are_not_minified_code(code, hit) -> None:
    import re
    rx = next(r[5] for r in command_rules.RULES if r[0] == "cmd_attrib_hide")
    assert bool(re.search(rx, code, re.IGNORECASE)) is hit


def test_a_file_called_by_its_hash_does_not_hide_its_name() -> None:
    assert pe._same_name("setup.exe", "d41d8cd98f00b204e9800998ecf8427e.exe") and pe._same_name("tool.exe ", "tool.exe")
    assert not pe._same_name("setup.exe", "invoice.exe")


def test_a_log_written_is_not_a_stage() -> None:
    assert report._SCRIPT.search(r"C:\Users\Public\run.vbs") and not report._SCRIPT.search(r"C:\Temp\log.txt")


def test_a_short_name_two_letters_away_is_another_word() -> None:
    from docutracex import domainsim, similarity
    th = dict(similarity.DEFAULTS)
    assert domainsim.compare("pypa.io", "paypal", "brand", th, ("paypal.com",)) is None
    assert domainsim.compare("paypa.io", "paypal", "brand", th, ("paypal.com",))
    assert domainsim.compare("paypaal-x.io", "paypal", "brand", th, ("paypal.com",))
