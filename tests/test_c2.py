"""C2 / implant configuration extraction (C2 / Beacons tab)."""

from __future__ import annotations

import base64
import struct
import sys
from pathlib import Path

import pytest

from docutracex import c2
from docutracex.c2 import cobalt, dotnet_rats, metasploit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms


def _scan(tmp_path: Path, name: str, data: bytes) -> list[dict]:
    p = tmp_path / name
    p.write_bytes(data)
    return c2.scan_object(p, data)


@pytest.mark.parametrize("name, family, c2_host", [
    ("c2/sample_cs_beacon.bin", "Cobalt Strike", "cdn-update.example.net"),
    ("c2/sample_msf_https_stager.bin", "Metasploit / Meterpreter", "cdn-update.example.net"),
    ("c2/sample_remcos.exe", "Remcos", "203.0.113.47"),
    ("c2/sample_asyncrat.exe", "AsyncRAT", "203.0.113.47"),
    ("c2/sample_quasar.exe", "QuasarRAT", "203.0.113.47"),
    ("c2/sample_njrat.exe", "njRAT", "cdn-update.example.net"),
    ("c2/sample_xworm.exe", "XWorm", "203.0.113.47"),
    ("c2/sample_redline.exe", "RedLine Stealer", "cdn-update.example.net"),
    ("c2/sample_snake_keylogger.exe", "Snake Keylogger", "mail.billing-portal.example"),
    ("c2/sample_raccoon_v2.exe", "Raccoon Stealer v2", "203.0.113.47"),
    ("c2/sample_warzone.exe", "Warzone / AveMaria", "cdn-update.example.net"),
])
def test_samples_yield_their_configuration(tmp_path: Path, name: str, family: str, c2_host: str) -> None:
    data = ms.c2_samples()[name]
    res = _scan(tmp_path, Path(name).name, data)
    assert [r["family"] for r in res] == [family]
    assert c2_host in res[0]["c2"]
    assert res[0]["confidence"] == "high"


def test_agenttesla_exfil_channel(tmp_path: Path) -> None:
    r = _scan(tmp_path, "at.exe", ms.agenttesla_exe())
    assert [x["family"] for x in r] == ["AgentTesla-like stealer"]
    s = r[0]["summary"]
    assert s["SMTP server"] == ["mail.billing-portal.example:587"]
    assert "facturas.envio@billing-portal.example" in s["Accounts"]
    assert s["Telegram-style bot token"].startswith("7012345678:")
    assert s["Chat id"] == "-1002026018700"
    assert {"mail.billing-portal.example", "api.telegram-relay.example"} <= set(r[0]["c2"])


def test_nanocore_is_identified_without_config(tmp_path: Path) -> None:
    from docutracex import c2 as c2_mod

    r = _scan(tmp_path, "nc.exe", ms.nanocore_exe())
    assert [x["family"] for x in r] == ["NanoCore"] and r[0]["c2"] == []
    r[0]["object"] = "nc.exe"
    assert c2_mod._finding(r[0])["severity"] == "medium"


def test_xworm_details(tmp_path: Path) -> None:
    s = _scan(tmp_path, "xw.exe", ms.xworm_exe())[0]["summary"]
    assert s["Splitter"] == "<Xwormmm>" and s["USB name"] == "USB.exe" and s["Mutex"] == "Kz3FvP9qLmX2bWsA"
    assert "cdn-update.example.net:7000" in s["C2"]


def test_cobalt_strike_fields(tmp_path: Path) -> None:
    r = _scan(tmp_path, "b.bin", ms.cs_beacon_blob())[0]
    s = r["summary"]
    assert s["C2"] == ["cdn-update.example.net:443"]
    assert s["Watermark"] == "20260187"
    assert s["Sleep / jitter"] == "45s / 25%"
    assert "factura_sync" in s["Pipe"]
    assert "rundll32.exe" in s["Spawn to"]


def test_cobalt_strike_builtin_decoder_without_1768(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cobalt, "_script", lambda: None)
    r = _scan(tmp_path, "b.bin", ms.cs_beacon_blob())[0]
    assert r["method"].startswith("built-in decoder (XOR 0x2e)")
    assert r["summary"]["C2"] == ["cdn-update.example.net:443"]
    # XOR 0x69 (Cobalt Strike 3.x) too
    blob = ms.cs_beacon_blob()
    plain = bytes(c ^ 0x2E for c in blob[len(ms.C2_STUB):])
    r = _scan(tmp_path, "b3.bin", ms.C2_STUB + bytes(c ^ 0x69 for c in plain))[0]
    assert "XOR 0x69" in r["method"] and r["summary"]["Type"] == "HTTPS"


def test_metasploit_reverse_tcp_x86_and_x64() -> None:
    x86 = (metasploit.BLOCK_API["x86"][0] + b"\x90" * 40
           + b"\x68" + bytes([192, 0, 2, 44]) + b"\x68\x02\x00" + struct.pack(">H", 4444) + b"\x89\xe6")
    r = metasploit.extract(x86)
    assert r["summary"]["C2"] == ["192.0.2.44:4444"] and r["summary"]["Transport"] == "reverse_tcp"
    x64 = (metasploit.BLOCK_API["x64"][0] + b"\x90" * 40
           + b"\x49\xbc\x02\x00" + struct.pack(">H", 8443) + bytes([198, 51, 100, 9]))
    r = metasploit.extract(x64)
    assert r["summary"]["C2"] == ["198.51.100.9:8443"] and r["summary"]["Architecture"] == "x64"


def test_metasploit_prologue_without_target_is_low_confidence() -> None:
    r = metasploit.extract(metasploit.BLOCK_API["x86"][0] + b"\x00" * 64)
    assert r["confidence"] == "low" and r["c2"] == []


def test_dcrat_salt_is_recognised() -> None:
    import binkit as bk

    master = b"DcKey0123456789abcdefABCDEF"
    enc = lambda v: ms._rat_encrypt(master, b"DcRatByqwqdanchun", v)
    exe = bk.pe(bits=32, gui=True, dotnet={
        "assembly": "Client", "strings": ["Aes256"],
        "user_strings": [enc("8848"), enc("cdn-update.example.net"), enc("1.0.7"), enc("DcRatMutex_qwqdanchun"),
                         base64.b64encode(master).decode()]})
    r = dotnet_rats.extract(exe)
    assert r["family"] == "DcRAT"
    assert r["summary"]["C2"] == ["cdn-update.example.net:8848"]


def test_user_strings_reader() -> None:
    import binkit as bk

    exe = bk.pe(bits=32, dotnet={"assembly": "A", "strings": [], "user_strings": ["hola", "x" * 200, "ñandú"]})
    assert dotnet_rats.user_strings(exe) == ["hola", "x" * 200, "ñandú"]


@pytest.mark.parametrize("name", ["ml/sample_dotnet_invoice_tool.dll", "ml/sample_dotnet_loader.exe",
                                  "ml/sample_dotnet_stealer.exe",
                                  "ml/sample_win32_invoice_calc.dll", "ml/sample_win64_packed_loader.exe"])
def test_no_configuration_in_other_binaries(tmp_path: Path, name: str) -> None:
    assert _scan(tmp_path, Path(name).name, ms.ml_samples()[name]) == []


def test_analyze_case_findings_and_dedup(tmp_path: Path) -> None:
    from docutracex.findings import finding_id

    orig = tmp_path / "orig.bin"
    orig.write_bytes(ms.cs_beacon_blob())
    ext = tmp_path / "extracted"
    (ext / "stage").mkdir(parents=True)
    (ext / "stage" / "copy.bin").write_bytes(ms.cs_beacon_blob())     # the same beacon again
    (ext / "stage" / "remcos.exe").write_bytes(ms.remcos_exe())
    res = c2.analyze(orig, ext)
    assert res["objects_scanned"] == 3
    assert [c["family"] for c in res["configs"]] == ["Cobalt Strike", "Remcos"]
    assert res["configs"][0]["also_in"] == ["extracted/stage/copy.bin"]
    f = res["findings"][0]
    assert f["severity"] == "high" and f["detail"].startswith("Cobalt Strike configuration (beacon): C2 ")
    assert res["configs"][0]["finding_id"] == finding_id("c2", f["rule"], f["location"], f["detail"])


def test_case_end_to_end_report_and_csv(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import io

    from fastapi.testclient import TestClient

    from docutracex import analyze, cases
    from docutracex.app import create_app
    from docutracex.config import settings

    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(ms.asyncrat_exe()), "factura.exe", cases_dir=tmp_path)
    cid = m["analysis_id"]
    analyze.analyze_case(tmp_path / cid)
    client = TestClient(create_app())
    comp = client.get(f"/api/cases/{cid}/components").json()
    assert comp["modules"]["c2"]["configs"][0]["family"] == "AsyncRAT"
    values = {i["value"] for i in comp["iocs"]["iocs"]}
    assert {"cdn-update.example.net", "203.0.113.47"} <= values
    f = next(x for x in comp["findings"] if x["source"] == "c2")
    assert "No IOCs marked" in client.get(f"/api/cases/{cid}/report").text
    assert "marked (0 of 1)" in client.get(f"/api/cases/{cid}/report").text
    client.put(f"/api/cases/{cid}/marks/{f['id']}", json={"state": "true_positive"})
    body = client.get(f"/api/cases/{cid}/report").text
    assert "C2 / implant configurations — marked (1 of 1)" in body and "AsyncMutex_6SI8OkPnk" in body
    csv = client.get(f"/api/cases/{cid}/c2.csv").content.decode("utf-8-sig")
    assert "AsyncRAT" in csv and "true_positive" in csv


def test_stealer_details(tmp_path: Path) -> None:
    rl = _scan(tmp_path, "rl.exe", ms.redline_exe())[0]["summary"]
    assert rl["C2"] == ["cdn-update.example.net:7712", "203.0.113.47:7712"] and rl["Build ID"] == "Factura_2026"
    sk = _scan(tmp_path, "sk.exe", ms.snake_exe())[0]["summary"]
    assert "SMTP server: mail.billing-portal.example" in sk["Exfiltration"] and "SMTP port: 587" in sk["Exfiltration"]
    assert "SMTP user: facturas.envio@billing-portal.example" in sk["Exfiltration"]
    rc = _scan(tmp_path, "rc.exe", ms.raccoon_exe())[0]["summary"]
    assert rc["C2"] == ["http://203.0.113.47/", "https://cdn-update.example.net/"] and rc["RC4 key"] == "edinayarossiya2026"
    wz = _scan(tmp_path, "wz.exe", ms.warzone_exe())[0]["summary"]
    assert wz["C2"] == ["cdn-update.example.net:5200"]


def test_darkgate_6_keeps_its_program_after_the_script(tmp_path: Path) -> None:
    """The script is found after 120 KB of something else and with made-up dates; the program after its end mark is put right."""
    import random

    import pefile

    from docutracex.c2 import stealers
    from docutracex.parsers import autoit
    good = ms.darkgate_a3x()
    p = tmp_path / "script.a3x"
    p.write_bytes(good)
    r = autoit.analyze(p, tmp_path / "out")
    assert {f["rule"] for f in r["findings"]} == {"autoit_a3x", "autoit_hidden_program"} and "120000 bytes" in r["findings"][-1]["detail"], r
    files = {n: Path(f).read_bytes() for f, n in r["_files"]}
    assert "inert DocuTraceX sample" in files["script.au3"].decode()
    pe = pefile.PE(data=files["program_after_the_script.exe"])
    assert pe.sections[0].Name.startswith(b".text") and len(files["program_after_the_script.exe"]) == 0x1200
    found = stealers.darkgate(files["program_after_the_script.exe"])
    assert found["summary"]["C2"] == ["http://cdn-update.example.net:8080", "http://203.0.113.47:8080"] and found["summary"]["Campaign"] == "factura2026"
    rnd = random.Random(5)
    for _ in range(60):                                        # damaged: nothing or something, never an exception
        bad = bytearray(good)
        for _i in range(4):
            bad[rnd.randrange(120_000, len(bad))] ^= 1 << rnd.randrange(8)
        for x in (autoit.hidden_program(bytes(bad[:rnd.randrange(121_000, len(bad))])),):
            stealers.darkgate(x or bytes(bad))


def test_an_installer_goes_before_the_autoit_script_it_carries(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    from docutracex.parsers import unpack
    seen = []
    for f in ("autoit", "inno"):
        monkeypatch.setitem(unpack._UNPACKERS, f, lambda _p, _o, f=f: seen.append(f) or {"status": "error", "tool": f, "detail": "no"})
    p = tmp_path / "setup.exe"
    p.write_bytes(b"MZ" + bytes(100) + b"Inno Setup Setup Data (6.3.0)" + bytes(100) + ms.a3x_blob("Exit"))
    unpack.process(p, p.read_bytes(), None, tmp_path / "o", use_die=False)
    assert seen == ["inno", "autoit"]


def test_darkgate_custom_alphabet(tmp_path: Path) -> None:
    r = _scan(tmp_path, "dg.bin", ms.darkgate_blob())
    assert [x["family"] for x in r] == ["DarkGate"]
    assert r[0]["summary"]["C2"] == ["http://cdn-update.example.net:2351", "http://203.0.113.47:2351"]
    assert r[0]["confidence"] == "medium"


def test_no_configuration_in_the_rest_of_the_samples(tmp_path: Path) -> None:
    import zipcrypto

    files = zipcrypto.extract(ROOT / "samples" / "samples.zip", tmp_path)
    hits = {}
    for f in files:
        rel = f.relative_to(tmp_path).as_posix()
        if not rel.startswith("c2/"):
            r = c2.scan_object(f, f.read_bytes())
            if r:
                hits[rel] = [x["family"] for x in r]
    # the .NET stealer and .NET Reactor samples exist to show their settings decrypted statically in the C2 tab;
    # the remote-support scam names AnyDesk's installer: RMM indicators only (no instance)
    # the memory dump holds the inert Metasploit exec shellcode on purpose (private RWX region);
    # hives / .reg files are left to the Registry rules (sample_more_rules.reg's AnyDesk service)
    assert hits == {"dotnet/sample_dotnet_reactor.exe": ["Pure family (PureLogs / PureHVNC / PureRAT)"],
                    "dotnet/sample_dotnet_stealer.exe": ["AgentTesla-like stealer"],
                    "email/sample_rmm_support_scam.eml": ["RMM: AnyDesk"],
                    "memdump/sample_memdump_factura.dmp": ["Metasploit payload (exec)"]}


def test_rmm_says_what_matched_and_skips_generic_signers() -> None:
    """An RMM detection lists each indicator with the text around it; a catalogue signer that signs
    far more than remote-access tools (Adobe for Pcvisit) is never enough; hives are not scanned."""
    from docutracex.c2 import rmm
    data = ms.rmm_support_scam_eml()
    r = rmm.extract(data, "sample_rmm_support_scam.eml")[0]
    assert r["family"] == "RMM: AnyDesk"
    assert any(m.startswith("anydesk.exe — …") and "[AnyDesk.exe]" in m and "offset" in m for m in r["summary"]["Matched"])
    cat = {"Pcvisit": {"files": [], "descriptions": [], "signers": ["Adobe Systems Incorporated"], "domains": [],
                       "category": "RMM"},
           "Facturemote": {"files": [], "descriptions": [], "signers": ["Contoso Remote SL"], "domains": [], "category": "RMM"}}
    whole, pieces = rmm._tokens("Acrobat Reader\nAdobe Systems Incorporated\nContoso Remote SL\n")
    assert [n for n, _w, _c in rmm.identify_lolrmm(whole, pieces, cat)] == ["Facturemote"]
    import regkit
    hive = regkit.build({"Software": {"AnyDesk": {"@values": [("Path", "REG_SZ", r"C:\\Program Files\\AnyDesk\\AnyDesk.exe")]}}},
                       file_name=r"\\??\\C:\\Users\\Ana\\NTUSER.DAT")
    assert not any(x["family"].startswith("RMM") for x in c2.scan_object(Path("NTUSER.DAT"), hive))
