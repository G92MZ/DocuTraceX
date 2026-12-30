"""What happened here (docutracex/story.py). Every address, name and file is invented."""

from __future__ import annotations

import importlib.util
import io
import sys
import threading
import time
from pathlib import Path

import pytest

from docutracex import story

sys.path.insert(0, str(Path(__file__).parent))
from test_findings_groups_ui import _free_port  # noqa: E402
from test_js_techniques import _analyze  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def F(rule: str, severity: str = "high", location: str = "", detail: str = "", state: str = "unreviewed", **more: object) -> dict:
    return {"id": f"{rule}@{location}", "source": "x", "rule": rule, "severity": severity, "detail": detail or rule, "location": location, "mark": {"state": state}, **more}


def _script(url: str, use: str, to: str = "", location: str = "") -> dict:
    return {"powershell": {"scripts": [{"location": location, "resolution": {"downloads": [{"url": url, "use": use, "saved_to": to, "resolved": True}]}}]}}


def _plain(items: list[dict]) -> list[str]:
    return [i["text"].replace(story.MARK, "`") for i in items]


MAIL = {"email": {"addresses": {"from": "pagos@visor.example"}, "attachments": [{"filename": "nota.docm"}]},
        "mailrules": {"engine": {"facts": {"reply_to": {"differs": True, "address": "otro@buzon.example"}, "links": {"domains": ["login.v1sor.example", "visor.example"]}}}},
        "domainsim": {"matches": [{"candidate_registrable": "v1sor.example", "reference": "visor"}]}}


def test_a_message_from_the_sender_to_what_it_is_after() -> None:
    at = "nested:nota.docm › macro"
    found = [F("spf_fail"), F("dmarc_fail"), F("bec_bank_details_change"), F("url_display_mismatch", "medium"), F("enable_content_lure", location=at), F("olevba_autoexec", "medium", at)]
    mods = {**MAIL, **_script("https://visor.example/b.exe", "saves it, then runs it", r"C:\Users\user\AppData\Local\Temp\b.exe", at)}
    r = story.build(found, mods, None, "aviso.eml")
    assert _plain(r["steps"]) == [
        "An e-mail says it comes from `pagos@visor.example`. SPF and DMARC fail and the replies go to `otro@buzon.example`.",
        "It announces new bank details. Its link leads to `login.v1sor.example`, which imitates `visor`.",
        r"`nota.docm` asks the reader to enable the macros and runs code when opened. It downloads `https://visor.example/b.exe`, saves it as `%TEMP%\b.exe` and runs it.",
        "It seems to be after a payment to another account and control of the computer."]
    assert r["steps"][0]["ids"] == ["spf_fail@", "dmarc_fail@"] and r["steps"][3]["deduced"] and not r["steps"][3]["ids"]
    assert _plain(r["missing"]) == ["`https://visor.example/b.exe` is not in the case: it is what would run next."] and r["missing"][0]["go"] == "iocs"


def test_marks_and_exceptions_change_it() -> None:
    assert not story.build([F("spf_fail", state="false_positive"), F("dmarc_fail", silenced={"why": "x"})], MAIL, None, "aviso.eml")["steps"]


def test_a_layer_of_the_file_is_the_file_and_the_worst_goes_first() -> None:
    mods = {"archive": {}, **_script("https://visor.example/a.ps1", "runs it as code (Invoke-Expression)", "", "nested:b.js › decrypted_x.ps1")}
    r = story.build([F("js_lolbin", "medium", "nested:a.js", "names a script host · T1218"), F("ps_download_run", "high", "nested:b.js › decrypted_x.ps1", "downloads and runs · T1105")], mods, None, "lote.zip")
    assert _plain(r["steps"])[0] == "`b.js` downloads `https://visor.example/a.ps1` and runs it without leaving a file."
    assert _plain(r["steps"][0]["also"]) == ["`a.js` runs programs or commands."] and r["steps"][0]["others"] == 1
    r = story.build([F("js_lolbin", "medium", "nested:decrypted_y.js", "names a script host · T1218")], {"javascript": {}}, None, "visor.js")
    assert _plain(r["steps"]) == ["`visor.js` runs programs or commands."]


def test_it_does_not_say_more_than_it_knows() -> None:
    js = {"javascript": {}}
    assert not story.build([F("ps_hollow_host", detail="process hollowing · T1055.012")], {"registry": {}}, None, "NTUSER.DAT")["steps"]          # a hive: the steps of the verdict
    assert not any(s.get("deduced") for s in story.build([F("ps_hollow_host", detail="process hollowing · T1055.012")], js, None, "a.js", "suspicious")["steps"])
    assert any(s.get("deduced") for s in story.build([F("ps_hollow_host", detail="process hollowing · T1055.012")], js, None, "a.js", "malicious")["steps"])
    assert not story.build([F("pe_section_wx", "medium")], js, None, "a.js")["steps"]                      # how it is built is not what it does


def test_what_could_not_be_seen() -> None:
    mods = {"javascript": {"scripts": [{"resolution": {"unresolved": [{"why": "the name of the method it calls is computed at run time"}]}}]}, "yara": {}}
    r = story.build([F("encrypted_archive", "medium", "nested:a.zip"), F("pe_malformed", "medium", "nested:b.html › c.exe")], mods, [{"step": "pdf: parser", "status": "error"}], "visor.js")
    assert _plain(r["missing"]) == ["`a.zip` is encrypted and could not be opened.", "A file inside `b.html` has a damaged header and could not be read whole.",
                                    "`visor.js`: the name of the method it calls is computed at run time.", "This step failed: pdf: parser."]
    assert all(m["do"] for m in r["missing"]) and r["not_run"] == ["C2 configuration", "Machine Learning"]


def test_a_value_cannot_leave_its_place() -> None:
    assert story.q(f"a{story.MARK}<b>\n") == f"{story.MARK}a <b>{story.MARK}"


@pytest.mark.skipif(importlib.util.find_spec("playwright") is None, reason="playwright not installed")
def test_on_the_page(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The sample message: the story is on top, a line opens its findings and nothing else, and a mark changes it."""
    import uvicorn
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    app = create_app()
    client = TestClient(app)
    cid, _ = _analyze(client, "sample.eml", io.BytesIO((SAMPLES / "email" / "sample.eml").read_bytes()).getvalue())
    told = client.get(f"/api/cases/{cid}/components").json()["verdict"]["story"]["steps"]
    assert len(told) == 4 and "`report.docm`" in _plain(told)[2] and told[2]["others"] == 3
    port = _free_port()
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.05)
    try:
        from playwright.sync_api import sync_playwright
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except Exception as exc:  # noqa: BLE001
                pytest.skip(f"chromium not available: {exc}")
            page = browser.new_page()
            errors: list[str] = []
            page.on("pageerror", lambda e: errors.append(str(e)))
            page.goto(f"http://127.0.0.1:{port}/")
            page.evaluate("(id) => openComponents(id, 'findings')", cid)
            page.wait_for_selector(".story > li")
            assert page.locator(".story > li").count() == 4 and page.locator(".story-missing li").count() >= 3, page.inner_text(".story-missing")
            page.click(".story > li:nth-child(1) > [data-story-ids]")
            seen = page.eval_on_selector_all("[data-frow]", "e => e.filter((x) => !x.hidden).map((x) => x.dataset.fid)")
            assert sorted(seen) == sorted(told[0]["ids"])
            page.click(".fg-reset")
            assert page.eval_on_selector_all("[data-frow]", "e => e.filter((x) => !x.hidden).length") > 80
            bec = next(f["id"] for f in client.get(f"/api/cases/{cid}/components").json()["findings"] if f["rule"] == "bec_bank_details_change")
            now = client.put(f"/api/cases/{cid}/marks/{bec}", json={"state": "false_positive"}).json()["verdict"]["story"]["steps"]
            assert "bank details" not in _plain(now)[1]
            assert not errors
            browser.close()
    finally:
        server.should_exit = True


# --- programs ------------------------------------------------------------------------------------

def _config(family: str, kind: str, servers: list[str], **summary: object) -> dict:
    return {"c2": {"configs": [{"family": family, "kind": kind, "finding_id": "c2:x@", "c2": servers, "summary": {"C2": servers, **summary}}]}}


EXE = F("pe_image", "info", detail="PE EXE (x64, 9 bytes)")


def test_a_program_says_what_it_is_and_what_it_can_do() -> None:
    r = story.build([EXE, F("pe_packed"), F("pe_inject_imports"), F("pe_download_run"), F("cmd_recovery_off", detail="carries a command: destroys backups or recovery options (ransomware) · T1490")], {"file": {}}, None, "visor.exe")
    assert _plain(r["steps"]) == ["`visor.exe` is a Windows program that hides its code, can download a program and run it and can put code in other programs. It carries an order that destroys backups or recovery options.",
                                  "It seems to be after control of the computer."]
    r = story.build([EXE, F("dotnet:identified", "info"), F("dotnet:assembly_load", "medium")], {"dotnet": {}}, None, "visor.exe")
    assert _plain(r["steps"])[0] == "`visor.exe` is a .NET program that loads code in memory."
    r = story.build([F("npm_install_code")], {"devpkg": {"label": "npm package"}, "archive": {}}, None, "visor.tgz")
    assert _plain(r["steps"])[0] == "`visor.tgz` is an npm package that runs code by itself."
    assert not story.build([EXE, F("pe_section_wx", "medium")], {"file": {}}, None, "visor.exe")["steps"]          # how it is built is not what it does


def test_a_family_says_what_its_settings_say() -> None:
    mods = _config("Acme", "stealer", ["visor.example:587"], Steals=["browser passwords", "FileZilla"], Persistence="Run key", **{"Install path": r"%AppData%\visor.exe", "Exfiltration": "Telegram bot token: 700:AAsecret", "SMTP password": "Clave0"})
    r = story.build([EXE, {**F("c2:x"), "id": "c2:x@"}], mods, None, "visor.exe")
    assert _plain(r["steps"]) == ["`visor.exe` is recognised as `Acme`, a stealer: it takes passwords and data. It talks to `visor.example:587`.",
                                  r"Its own settings say that it copies itself to `%AppData%\visor.exe`, it stays on the computer with `Run key`, it takes `browser passwords` and `FileZilla` and it sends what it takes by Telegram.",
                                  "It seems to be after passwords."]
    assert "secret" not in str(r) and "Clave0" not in str(r)
    hook = story.build([EXE, {**F("c2:x"), "id": "c2:x@"}], _config("Acme", "RAT", ["https://discord.com/api/webhooks/100/Inert-token"]), None, "visor.exe")
    assert "`https://discord.com/api/webhooks/100/…`" in _plain(hook["steps"])[0]
    only = story.build([EXE, {**F("c2:x"), "id": "c2:x@"}], {"c2": {"configs": [{"family": "Acme", "kind": "indicators", "finding_id": "c2:x@", "summary": {}}]}}, None, "visor.exe", "suspicious")
    assert _plain(only["steps"]) == ["`visor.exe` has signs of `Acme`, but its settings were not read."]
    dropped = story.build([EXE, {**F("c2:x", state="false_positive"), "id": "c2:x@"}], mods, None, "visor.exe")
    assert not dropped["steps"]


def test_what_a_program_hides_is_said_once() -> None:
    found = [EXE, F("pe_packed"), F("pe_no_imports", "medium"), F("pe_protector")]
    assert _plain(story.build(found, {"file": {}}, None, "visor.exe")["missing"]) == ["`visor.exe` hides its code, so what it does could only be read in part."]
    assert not story.build([*found, F("pe_unpacked", "medium")], {"file": {}}, None, "visor.exe")["missing"]       # it was opened
    final = "Probable final payload without a readable configuration"
    r = story.build([EXE, *[F("c2:dynamic_analysis", "low", f"nested:{x}.exe", final) for x in "abc"]], {"archive": {}}, None, "lote.zip")
    assert _plain(r["missing"]) == ["`a.exe`, `b.exe` and 1 more look like final programs, but their settings could not be read."]


def test_every_order_a_program_can_carry_reads_well() -> None:
    from docutracex.parsers import command_rules
    for r in [*command_rules.RULES, *command_rules.UNIX_RULES]:
        [s] = story.build([EXE, F(r[0], "medium", detail=f"carries a command: {r[4]} · {r[2]}")], {"file": {}}, None, "visor.exe", "suspicious")["steps"]
        verb = _plain([s])[0].split("an order that ")[1].split()[0]
        assert verb == "is" or verb.endswith("s") and verb not in ("process", "access"), (r[0], s["text"])


@pytest.mark.parametrize("name", ["c2/sample_remcos.exe", "windows-pe/sample_win32_downloader.exe"])
def test_the_program_samples(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str) -> None:
    from fastapi.testclient import TestClient

    from docutracex.app import create_app
    from docutracex.config import settings
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    path = next(SAMPLES.rglob(name.split("/")[1]))
    client = TestClient(create_app())
    cid, _ = _analyze(client, path.name, path.read_bytes())
    s = client.get(f"/api/cases/{cid}/components").json()["verdict"]["story"]
    assert s["steps"] and path.name in s["steps"][0]["text"] and s["steps"][0]["ids"]
    assert path.name in client.get(f"/api/cases/{cid}/onepage/copy").json()["markdown"]
