"""Reputation tab: a case's hashes, domains, IPs and URLs looked up in VirusTotal, MalwareBazaar and AbuseIPDB.
A stand-in session answers here; nothing goes to the Internet. Inert values only (``*.example``, RFC 5737)."""

from __future__ import annotations

import base64
import json
import threading
from pathlib import Path
from typing import Any

import pytest

from docutracex import appsettings, reputation
from docutracex.config import settings
from docutracex.storage import write_json

CASE_SHA = "a" * 64
DLL_SHA = "b" * 64
STAGE_SHA = "c" * 64


@pytest.fixture()
def store(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> dict[str, Any]:
    data: dict[str, Any] = {"reputation": {"vt_key": "vt-test-key-0001", "abuseipdb_key": "ab-test-key-0002"},
                            "abusech": {"auth_key": "abusech-test-key-3"}}
    monkeypatch.setattr(appsettings, "load", lambda: json.loads(json.dumps(data)))
    monkeypatch.setattr(appsettings, "save", lambda d: data.clear() or data.update(d))
    monkeypatch.setattr(appsettings, "email_settings", lambda: {"own_domains": ["factura-propia.es"], "brands": []})
    for k in ("DOCUTRACEX_VT_KEY", "DOCUTRACEX_ABUSEIPDB_KEY", "DOCUTRACEX_ABUSECH_KEY"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setattr(settings, "tools_dir", tmp_path / "tools")
    reputation._VT_PACER = None
    return data


def _case(tmp_path: Path) -> Path:
    root = tmp_path / "cases" / "20261217-000000-abcdef12"
    (root / "results").mkdir(parents=True)
    write_json(root / "case.json", {"analysis_id": root.name, "original": {"filename": "factura_2026-0187.zip",
                                                                           "hashes": {"sha256": CASE_SHA}}})
    write_json(root / "results" / "nested.json", {"tree": [
        {"filename": "factura.dll", "sha256": DLL_SHA, "children": [
            {"filename": "decrypted_powershell-stage_cccc.ps1", "sha256": STAGE_SHA, "children": []}]}]})

    def ioc(t: str, v: str) -> dict[str, Any]:
        return {"type": t, "value": v, "count": 1, "occurrences": [{"module": "nested", "location": "factura.dll"}]}
    write_json(root / "results" / "iocs.json", {"iocs": [
        ioc("ipv4", "8.8.4.4"), ioc("ipv4", "198.51.100.23"), ioc("ipv4", "10.0.0.5"),
        ioc("domain", "cdn-update.example.net"), ioc("domain", "pago-factura.top"), ioc("domain", "login.microsoftonline.com"),
        ioc("domain", "vpn.factura-propia.es"),
        ioc("url", "http://pago-factura.top/f/2026-0187.bin"), ioc("url", "http://203.0.113.47/a.ps1"),
        ioc("hash_like", "d" * 32), ioc("command", "powershell -nop")]})
    return root


class FakeResp:
    def __init__(self, code: int, data: Any) -> None:
        self.status_code, self._d = code, data

    def json(self) -> Any:
        if self._d is None:
            raise ValueError("no json")
        return self._d


class FakeSession:
    """VirusTotal knows the DLL (52/70) and the .top domain; MalwareBazaar the DLL; AbuseIPDB scores 8.8.4.4 0."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, url: str, **kw: Any) -> FakeResp:
        self.calls.append((method, url))
        h = kw.get("headers") or {}
        if "virustotal" in url:
            assert h.get("x-apikey") == "vt-test-key-0001"
            if url.endswith("/files/" + DLL_SHA):
                return FakeResp(200, {"data": {"attributes": {
                    "last_analysis_stats": {"malicious": 52, "suspicious": 1, "undetected": 17, "harmless": 0},
                    "popular_threat_classification": {"suggested_threat_label": "trojan.factura/loader"},
                    "meaningful_name": "factura.dll", "first_submission_date": 1766000000}}})
            if url.endswith("/domains/pago-factura.top"):
                return FakeResp(200, {"data": {"attributes": {
                    "last_analysis_stats": {"malicious": 1, "harmless": 60}}}})
            if "/ip_addresses/8.8.4.4" in url:
                return FakeResp(200, {"data": {"attributes": {"last_analysis_stats": {"harmless": 70},
                                                              "country": "US", "as_owner": "EXAMPLE-AS"}}})
            return FakeResp(404, {"error": {"code": "NotFoundError"}})
        if "mb-api.abuse.ch" in url:
            assert h.get("Auth-Key") == "abusech-test-key-3"
            if kw["data"]["hash"] == DLL_SHA:
                return FakeResp(200, {"query_status": "ok", "data": [{
                    "sha256_hash": DLL_SHA, "signature": "FacturaLoader", "tags": ["dll", "invoice"],
                    "first_seen": "2026-12-01 10:00:00", "file_name": "factura.dll", "file_type": "dll"}]})
            return FakeResp(200, {"query_status": "hash_not_found"})
        if "abuseipdb" in url:
            assert h.get("Key") == "ab-test-key-0002"
            return FakeResp(200, {"data": {"abuseConfidenceScore": 0, "totalReports": 0, "countryCode": "US",
                                           "isp": "Example ISP", "isTor": False}})
        raise AssertionError(url)


def test_collect_skips_what_says_nothing_or_should_not_leave(store: dict, tmp_path: Path) -> None:
    items = {(i["kind"], i["value"]): i for i in reputation.collect(_case(tmp_path))}
    assert items[("file", CASE_SHA)]["where"].endswith("(the case)") and "skip" not in items[("file", CASE_SHA)]
    assert "skip" not in items[("file", DLL_SHA)]
    assert "decoded by DocuTraceX" in items[("file", STAGE_SHA)]["skip"]
    assert "documentation" in items[("ip", "198.51.100.23")]["skip"] and items[("ip", "10.0.0.5")]["skip"]
    assert "skip" not in items[("ip", "8.8.4.4")]
    assert "reserved" in items[("domain", "cdn-update.example.net")]["skip"]
    assert "trusted service" in items[("domain", "login.microsoftonline.com")]["skip"]
    assert "organisation" in items[("domain", "vpn.factura-propia.es")]["skip"]
    assert "skip" not in items[("domain", "pago-factura.top")]
    assert items[("url", "http://203.0.113.47/a.ps1")]["skip"] and "skip" not in items[("url", "http://pago-factura.top/f/2026-0187.bin")]
    assert ("file", "d" * 32) in items and not any(k[0] == "command" for k in items)


def test_run_asks_each_provider_what_it_knows_and_caches(store: dict, tmp_path: Path,
                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)
    root = _case(tmp_path)
    s = FakeSession()
    res = reputation.run(root, session=s)
    by = {(i["kind"], i["value"]): i for i in res["items"]}
    dll = by[("file", DLL_SHA)]
    assert dll["verdict"] == "malicious"
    assert dll["results"]["vt"]["malicious"] == 52 and dll["results"]["vt"]["label"] == "trojan.factura/loader"
    assert dll["results"]["mb"]["label"] == "FacturaLoader" and dll["results"]["mb"]["link"].endswith(DLL_SHA + "/")
    assert by[("domain", "pago-factura.top")]["verdict"] == "suspicious"
    ip = by[("ip", "8.8.4.4")]
    assert ip["verdict"] == "clean" and ip["results"]["abuseipdb"]["score"] == 0 and "mb" not in ip["results"]
    assert by[("file", CASE_SHA)]["verdict"] == "unknown"
    url = by[("url", "http://pago-factura.top/f/2026-0187.bin")]
    uid = base64.urlsafe_b64encode(url["value"].encode()).decode().rstrip("=")
    assert ("GET", f"https://www.virustotal.com/api/v3/urls/{uid}") in s.calls
    assert not any("198.51.100.23" in u or "example.net" in u or STAGE_SHA in u for _m, u in s.calls)
    assert res["state"] == "done" and res["counts"]["malicious"] == 1 and res["counts"]["skipped"] >= 6
    stored = json.loads((root / "results" / "reputation.json").read_text())
    assert stored["progress"]["done"] == stored["progress"]["total"] == len(s.calls)
    again = FakeSession()
    res2 = reputation.run(root, session=again)
    assert again.calls == [] and next(i for i in res2["items"] if i["value"] == DLL_SHA)["results"]["vt"]["cached"]
    forced = FakeSession()
    reputation.run(root, session=forced, force=True)
    assert len(forced.calls) == len(s.calls)


def test_a_refused_key_stops_that_provider_only(store: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)

    class Refused(FakeSession):
        def request(self, method: str, url: str, **kw: Any) -> FakeResp:
            if "virustotal" in url:
                self.calls.append((method, url))
                return FakeResp(401, {"error": {"code": "WrongCredentialsError"}})
            return super().request(method, url, **kw)
    s = Refused()
    res = reputation.run(_case(tmp_path), session=s)
    assert sum(1 for _m, u in s.calls if "virustotal" in u) == 1
    assert "key refused" in res["notes"]["vt"]
    assert next(i for i in res["items"] if i["value"] == DLL_SHA)["verdict"] == "malicious"     # MalwareBazaar


def test_free_virustotal_is_paced_to_its_quota() -> None:
    slept: list[float] = []
    p = reputation._Pacer(4, 6, sleep=lambda s: slept.append(s) or p.calls.__setitem__(0, p.calls[0] - 61))
    stop = threading.Event()
    for _ in range(5):
        p.wait(stop)
    assert slept                                           # the fifth waited for the minute to pass
    p.wait(stop)
    with pytest.raises(reputation.QuotaExhausted):
        p.wait(stop)                                       # the seventh is over the day's 6


def test_settings_never_show_a_key_back(store: dict) -> None:
    pub = reputation.public_settings()
    assert pub["vt"] == {"configured": True, "hint": "…0001"} and pub["mb"]["configured"]
    assert "vt-test-key-0001" not in json.dumps(pub)
    out = reputation.save_settings({"vt_key": "", "vt_premium": True, "auto": True})
    assert not out["vt"]["configured"] and out["vt_premium"] and out["auto"]
    with pytest.raises(ValueError):
        reputation.save_settings({"abuseipdb_key": "bad key with spaces"})


def test_without_keys_nothing_starts(store: dict, tmp_path: Path) -> None:
    store["reputation"] = {}
    store["abusech"] = {}
    with pytest.raises(ValueError):
        reputation.start(_case(tmp_path))


def test_indicators_typed_by_the_analyst_are_recognised() -> None:
    c = reputation.classify
    assert c("D" * 64) == {"kind": "file", "value": "d" * 64} and c("e" * 32)["kind"] == "file"
    assert c("8.8.4.4") == {"kind": "ip", "value": "8.8.4.4"} and c("2001:4860:4860::8844")["kind"] == "ip"
    assert c("hxxp://pago-factura[.]top/f/2026-0187.bin") == {"kind": "url",
                                                              "value": "http://pago-factura.top/f/2026-0187.bin"}
    assert c("Pago-Factura[.]Top") == {"kind": "domain", "value": "pago-factura.top"}
    assert c("factura 2026-0187") is None and c("not_a_domain") is None and c("") is None
    items, bad = reputation.manual_items(["8.8.4.4", "8.8.4.4", "198.51.100.23", "cdn.factura.example",
                                          "pago-factura.top", "???"])
    by = {i["value"]: i for i in items}
    assert len(items) == 4 and bad == ["???"] and all(i["where"] == "added by you" for i in items)
    assert by["198.51.100.23"]["skip"] and by["cdn.factura.example"]["skip"] and "skip" not in by["pago-factura.top"]


def test_without_a_case_only_the_analysts_indicators_are_looked_up(store: dict, tmp_path: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)
    mine, bad = reputation.manual_items([DLL_SHA, "8.8.4.4", "nonsense here"])
    s = FakeSession()
    res = reputation.run(None, session=s, extra_items=mine, rejected=["nonsense here"])
    assert [i["value"] for i in res["items"]] == [DLL_SHA, "8.8.4.4"] and "1 line(s)" in res["notes"]["input"]
    assert res["items"][0]["verdict"] == "malicious"
    assert (settings.tools_dir / "reputation" / "adhoc.json").is_file()
    assert reputation.state(None)["items"][0]["value"] == DLL_SHA
    with pytest.raises(ValueError):
        reputation.start(None, extra=["nonsense"])


def test_a_case_run_takes_the_analysts_extra_indicators(store: dict, tmp_path: Path,
                                                        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)
    root = _case(tmp_path)
    before = reputation.state(root)
    assert before["state"] == "never" and any(i["value"] == DLL_SHA for i in before["items"])     # preview
    assert before["estimate"]["lookups"]["vt"] > 0 and before["estimate"]["minutes"] > 0
    mine, _bad = reputation.manual_items(["9.9.9.9", DLL_SHA])
    res = reputation.run(root, session=FakeSession(), extra_items=mine)
    added = [i for i in res["items"] if i.get("manual")]
    assert [i["value"] for i in added] == ["9.9.9.9"]              # the DLL is in the case already


def test_a_429_waits_and_tries_once_more(store: dict, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)

    class Busy(FakeSession):
        n = 0

        def request(self, method: str, url: str, **kw: Any) -> FakeResp:
            if "abuseipdb" in url and Busy.n == 0:
                Busy.n += 1
                return FakeResp(429, None)
            return super().request(method, url, **kw)
    waits: list[float] = []
    mine, _ = reputation.manual_items(["8.8.4.4"])
    res = reputation.run(None, session=Busy(), extra_items=mine, sleep=waits.append)
    assert waits == [reputation.BACKOFF_S] and res["items"][0]["results"]["abuseipdb"]["score"] == 0
    assert "abuseipdb" not in res["notes"]


def test_pacing_stays_under_each_services_quota() -> None:
    assert reputation.PACE["vt"][0] < 4 and reputation.PACE["vt"][1] < 500
    assert reputation.PACE["abuseipdb"][1] < 1000


def test_the_tab_shows_indicators_found_after_the_last_lookup(store: dict, tmp_path: Path,
                                                               monkeypatch: pytest.MonkeyPatch) -> None:
    """Look a case up, then the C2 tab (or Dynamic, or a re-run) finds more: the tab lists them as new, with the
    old answers kept on the rest, and the next lookup asks only the cache-less ones."""
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)
    root = _case(tmp_path)
    reputation.run(root, session=FakeSession())
    write_json(root / "results" / "c2.json", {"configs": [{"family": "AsyncRAT", "c2": ["9.9.9.9:6606"],
                                                           "dead_drop": ["https://paste.example.org/raw/f2026"]}]})
    st = reputation.state(root)
    by = {(i["kind"], i["value"]): i for i in st["items"]}
    assert by[("ip", "9.9.9.9")].get("new") and by[("ip", "9.9.9.9")]["where"].startswith("c2 · AsyncRAT")
    assert by[("file", DLL_SHA)]["verdict"] == "malicious" and not by[("file", DLL_SHA)].get("new")
    assert by[("domain", "paste.example.org")]["skip"]                  # a reserved name, from the dead drop URL
    assert st["counts"]["new"] == 1 and st["counts"]["malicious"] == 1
    assert st["estimate"]["lookups"] == {"vt": 1, "mb": 0, "abuseipdb": 1}
    again = FakeSession()
    res = reputation.run(root, session=again)
    assert len(again.calls) == 2                                           # 9.9.9.9 in VT and AbuseIPDB: the rest cached
    assert next(i for i in res["items"] if i["value"] == "9.9.9.9")["verdict"] == "clean"


def test_a_failed_lookup_says_why_without_the_key(store: dict) -> None:
    class ProxyError(Exception):
        pass

    class SSLError(Exception):
        pass
    assert "proxy" in reputation._why(ProxyError("Unable to connect to proxy"))
    assert "CA_BUNDLE" in reputation._why(SSLError("certificate verify failed"))
    assert "vt-test-key-0001" not in reputation._why(ValueError("https://x.example/?apikey=vt-test-key-0001"))
    seen: dict = {}

    class S(FakeSession):
        def request(self, method: str, url: str, **kw: Any) -> FakeResp:
            seen.update(kw.get("headers") or {})
            return super().request(method, url, **kw)
    reputation.abuseipdb_lookup(S(), "ab-test-key-0002", "ip", "8.8.4.4")
    assert seen.get("User-Agent") == "DocuTraceX" and seen.get("Key") == "ab-test-key-0002"


def test_lookups_go_direct_unless_the_proxy_is_asked_for(store: dict, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex.netcheck import http
    got: list = []
    monkeypatch.setattr(http, "session", lambda proxy, strict_tls=None: got.append(proxy) or object())
    monkeypatch.setattr(appsettings, "proxy_url", lambda net=None: "http://proxy.example:8080")
    reputation._session()
    reputation.save_settings({"use_proxy": True})
    reputation._session()
    assert got == [None, "http://proxy.example:8080"]


def test_the_lookup_reaches_findings_the_report_and_the_ai(store: dict, tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(reputation._Pacer, "wait", lambda self, stop: None)
    root = _case(tmp_path)
    assert reputation.findings(root) == []                               # never looked up: nothing
    reputation.run(root, session=FakeSession())
    fs = {f["rule"]: f for f in reputation.findings(root)}
    assert fs["reputation:file"]["severity"] == "high" and "FacturaLoader" in fs["reputation:file"]["detail"]
    assert fs["reputation:domain"]["severity"] == "medium"
    assert reputation.findings(root) == list(fs.values())                # stable ids
    from docutracex import marks
    from docutracex.storage import CasePaths
    paths = CasePaths(root.name, cases_dir=root.parent)
    write_json(paths.subresult("findings"), {"findings": []})
    assert {f["source"] for f in marks.case_findings(paths)} == {"reputation"}
    from docutracex import report
    html = report._reputation_section(paths)
    assert "known as malicious or suspicious (2 of" in html and "bazaar.abuse.ch/sample/" in html
    from docutracex import ai_tools
    monkeypatch.setattr(ai_tools, "_paths", lambda cid: paths)
    r = ai_tools.get_reputation(root.name, verdict="malicious")
    assert [i["value"] for i in r["items"]] == [DLL_SHA] and r["items"][0]["said"][0].startswith("VirusTotal: 52/70")
    from docutracex import mdreport
    md = mdreport._reputation(root.name)
    assert "| file | " + DLL_SHA in md and "MalwareBazaar: FacturaLoader" in md


def test_a_service_with_no_key_says_so(store: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never asked is not "nothing known": the report, the Markdown, the MCP answer and the tab say which ones had no key."""
    store["abusech"] = {"auth_key": ""}
    root = _case(tmp_path)
    write_json(root / "results" / "reputation.json", {
        "state": "done", "providers": ["vt", "abuseipdb"], "finished_utc": "2026-12-17T10:00:00Z", "counts": {},
        "items": [{"kind": "file", "value": CASE_SHA, "where": "x", "verdict": "unknown", "results": {"vt": {"found": False}}}]})
    st = reputation.state(root)
    assert reputation.coverage(st) == (["VirusTotal", "AbuseIPDB"], ["MalwareBazaar"])
    from docutracex import ai_tools, mdreport, report
    from docutracex.storage import CasePaths
    paths = CasePaths(root.name, cases_dir=root.parent)
    assert "VirusTotal and AbuseIPDB (not asked, no key: MalwareBazaar) on" in report._reputation_section(paths)
    monkeypatch.setattr(ai_tools, "_paths", lambda cid: paths)
    assert ai_tools.get_reputation(root.name)["no_key"] == ["MalwareBazaar"]
    assert "Not asked, no key: MalwareBazaar." in mdreport._reputation(root.name)
    store["reputation"], store["abusech"] = {}, {}
    assert reputation.coverage({"providers": []}) == ([], ["VirusTotal", "MalwareBazaar", "AbuseIPDB"])


def test_the_tab_draws_every_service() -> None:
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("node not available")
    js = (Path(reputation.__file__).parent / "web" / "static" / "app.js").read_text(encoding="utf-8")
    part = js[js.index("const repNoKey ="):js.index("let _repCase =")]
    code = "const escapeHtml = (x) => String(x);\n" + part + """
console.log(JSON.stringify([repCell("mb", undefined, true), repCell("vt", undefined, false), repCell("vt", {found: false}, true)]));"""
    said = json.loads(subprocess.run([node, "-e", code], capture_output=True, text=True, check=True).stdout)
    assert "no key" in said[0] and "set-keys" in said[0] and "no key" not in said[1] and "not found" in said[2]
    assert "const provs = Object.keys(REP_PROV);" in js
