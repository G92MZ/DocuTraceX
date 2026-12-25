"""Code analysis engine (Rizin + rz-ghidra): Go phases 3-4 and the native Code tab."""

from __future__ import annotations

import importlib.util
import io
import json
import sys
from pathlib import Path

import pytest

from docutracex import codeanalysis as ca
from docutracex.codeanalysis import case as code_case
from docutracex.codeanalysis import priority
from docutracex.golang import detect

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import make_samples as ms

CODE = ms.code_samples()
URL = ms.CODE_URL
needs_rizin = pytest.mark.skipif(not ca.available(), reason="Rizin + rz-ghidra not provisioned")


def test_priority_categories_and_reasons() -> None:
    fn = {"name": "main.beacon", "named": True, "size": 120, "loops": 1, "xor_ops": 3}
    pts, reasons, cats = priority.score(fn, ["net/http.(*Client).Do", "os/exec.(*Cmd).Run"], [URL], "go")
    assert {"network", "exec", "transform"} <= set(cats)
    assert pts >= 30 + 30 + 20 + 15
    assert any("URL" in r for r in reasons) and any("XOR" in r for r in reasons)
    _p, _r, ncats = priority.score({"name": "fcn.1"}, ["imp.KERNEL32.dll_VirtualAlloc", "imp.KERNEL32.dll_WriteProcessMemory"], [], "native")
    assert "process" in ncats
    # a huge init table gets no size bonus
    assert priority.score({"name": "x", "size": 160000}, [], [], "go")[0] == 0


def test_readable_callee_names() -> None:
    assert ca._readable("sym.imp.KERNEL32.dll_VirtualAlloc") == "imp.KERNEL32.dll_VirtualAlloc"
    assert ca._readable("sym.main.foo") == "main.foo"
    assert ca._readable("fcn.00401000") == "fcn.00401000"


def test_go_names_from_the_own_pclntab_parser() -> None:
    data = CODE["go/sample_go_code.exe"]
    r = detect.identify(data)
    assert r["state"] in ("Confirmed", "Likely")
    names = code_case.go_names(data, r)
    by = {n["name"]: n for n in names}
    assert {"main.main", "main.decryptConfig", "main.beacon", "net/http.(*Client).Do"} <= set(by)
    assert by["main.main"]["start"] == 0x140001000 and by["main.main"]["user"]
    assert not by["net/http.(*Client).Do"]["user"]


def test_dotnet_is_left_to_its_own_analysis() -> None:
    assert code_case.is_dotnet(ms.agenttesla_exe())
    assert not code_case.is_dotnet(CODE["code/sample_code_loader.exe"])


def test_result_ids_are_validated(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        code_case.result_file(tmp_path, "../../etc", "go")
    with pytest.raises(ValueError):
        code_case.result_file(tmp_path, "a" * 64, "python")


@needs_rizin
def test_native_engine(tmp_path: Path) -> None:
    p = tmp_path / "loader.exe"
    p.write_bytes(CODE["code/sample_code_loader.exe"])
    out = tmp_path / "code.json"
    s = ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tmp_path / "lock")
    assert s["status"] == "ok" and s["functions_analyzed"] == 3 and s["decompiled"] == 3
    full = json.loads(out.read_text())
    top = full["functions"][0]
    assert "network" in top["categories"] and any(st["value"] == URL for st in top["strings"])
    dec = next(f for f in full["functions"] if f.get("xor_keys"))
    assert dec["loops"] >= 1 and "transform" in dec["categories"]
    entry = next(f for f in full["functions"] if f["name"] == "entry0")
    assert len(entry["calls"]) == 2
    assert all(f["callers"] == [entry["addr"]] for f in full["functions"] if f is not entry)
    code = full["decompiled"][str(top["addr"])]["code"]
    assert "InternetOpenUrlA" in code and URL in code
    api = {a["name"]: a for a in full["apis"]}
    assert api["InternetOpenUrlA"]["used_by"] == [top["name"]] and "network" in api["InternetOpenUrlA"]["categories"]


@needs_rizin
def test_go_engine_restores_names(tmp_path: Path) -> None:
    data = CODE["go/sample_go_code.exe"]
    p = tmp_path / "agent.exe"
    p.write_bytes(data)
    names = code_case.go_names(data, detect.identify(data))
    out = tmp_path / "go.json"
    s = ca.analyze(p, mode="go", names=names, out_file=out, lock_path=tmp_path / "lock")
    assert s["status"] == "ok" and s["top"][0]["name"] == "main.beacon"
    full = json.loads(out.read_text())
    by = {f["name"]: f for f in full["functions"]}
    assert by["main.main"]["callee_names"] == ["main.decryptConfig", "runtime.newproc", "runtime.deferreturn"]
    assert {"entry", "goroutine", "defer"} <= set(by["main.main"]["traits"])
    assert by["main.main"]["spawns"] == [by["main.main.func1"]["addr"]]          # go func1()
    assert "closure" in by["main.main.func1"]["traits"]
    assert by["main.beacon"]["strings"][0]["value"] == URL                # Go string: pointer + length
    assert "net/http.(*Client).Do" in full["decompiled"][str(by["main.beacon"]["addr"])]["code"]
    one = ca.decompile_one(p, by["main.decryptConfig"]["addr"], mode="go", names=names, lock_path=tmp_path / "lock")
    assert one["status"] == "ok" and "0xa5" in one["code"] and one["ops"]

    g = code_case.graph(full)
    kinds = {(e["from"], e["to"]): e["kind"] for e in g["edges"]}
    assert kinds[(by["main.main"]["addr"], by["main.main.func1"]["addr"])] == "goroutine"
    assert g["roots"][0] == by["main.main"]["addr"]
    path = next(p["path"] for p in g["paths"] if p["target"] == "ext:net/http.(*Client).Do")
    assert path == [by["main.main"]["addr"], by["main.main.func1"]["addr"], by["main.beacon"]["addr"],
                    "ext:net/http.(*Client).Do"]
    cfg = ca.cfg_one(p, by["main.decryptConfig"]["addr"], mode="go", names=names, lock_path=tmp_path / "lock")
    assert cfg["status"] == "ok" and len(cfg["blocks"]) == 3 and cfg["loops"] == 1
    assert {e["kind"] for e in cfg["edges"]} >= {"jump", "fail"}


@needs_rizin
def test_case_pipeline_go_and_native(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient

    from docutracex import analyze, cases
    from docutracex.app import create_app
    from docutracex.config import settings

    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    monkeypatch.setattr(settings, "goresym_executable", lambda: None)
    client = TestClient(create_app())

    m = cases.create_case(io.BytesIO(CODE["go/sample_go_code.exe"]), "factura.exe", cases_dir=tmp_path)
    cid = m["analysis_id"]
    analyze.analyze_case(tmp_path / cid)
    comp = client.get(f"/api/cases/{cid}/components").json()
    obj = comp["modules"]["golang"]["objects"][0]
    assert "_pcln" not in obj["result"]
    c = obj["code"]
    assert c["status"] == "ok" and c["mode"] == "go" and c["functions_total"] >= 4
    assert "code" not in comp["modules"]                       # Go objects are not repeated in the Code tab
    ov = client.get(f"/api/cases/{cid}/code/{c['sha256']}/go").json()
    assert ov["functions"][0]["name"] == "main.beacon" and ov["strings"][0]["value"] == URL
    addr = ov["functions"][0]["addr"]
    fv = client.get(f"/api/cases/{cid}/code/{c['sha256']}/go/fn/{addr}").json()
    assert fv["decompiled"]["status"] == "ok" and fv["callers"][0]["name"] == "main.main.func1" and fv["ops"]
    dv = client.post(f"/api/cases/{cid}/code/{c['sha256']}/go/fn/{addr}/decompile").json()
    assert dv["decompiled"]["on_demand"] is True
    assert obj["types"]["with_methods"] == 6        # main.Config, http.Client, cipher.gcm, registry.Key, exec.Cmd, windows.LazyDLL
    ty = client.get(f"/api/cases/{cid}/golang/{c['sha256']}/types").json()
    cfgt = next(t for t in ty["types"] if t["name"] == "main.Config")
    assert cfgt["methods"][0]["method"] == "load" and cfgt["source"] == "method names"
    assert client.get(f"/api/cases/{cid}/golang/{'0' * 64}/types").status_code == 404
    g = client.get(f"/api/cases/{cid}/code/{c['sha256']}/go/graph").json()
    assert any(e["kind"] == "goroutine" for e in g["edges"]) and g["paths"]
    cf = client.get(f"/api/cases/{cid}/code/{c['sha256']}/go/fn/{addr}/cfg").json()
    assert cf["status"] == "ok" and cf["blocks"]
    assert client.get(f"/api/cases/{cid}/code/{c['sha256']}/go/fn/{addr}/cfg").json() == cf     # cached
    assert client.get(f"/api/cases/{cid}/code/{'0' * 64}/go").status_code == 404
    assert client.get(f"/api/cases/{cid}/code/xyz/go").status_code == 400

    m2 = cases.create_case(io.BytesIO(CODE["code/sample_code_loader.exe"]), "loader.exe", cases_dir=tmp_path)
    cid2 = m2["analysis_id"]
    analyze.analyze_case(tmp_path / cid2)
    comp2 = client.get(f"/api/cases/{cid2}/components").json()
    co = comp2["modules"]["code"]["objects"][0]
    assert co["original"] and co["code"]["status"] == "ok" and co["code"]["apis"] == 5
    ov2 = client.get(f"/api/cases/{cid2}/code/{co['sha256']}/native").json()
    assert ov2["apis"][0]["used_by"]


def test_diagnostics_has_rizin_check() -> None:
    from docutracex.deps import run_checks

    c = next(x for x in run_checks()["checks"] if x["name"] == "Rizin + rz-ghidra (code analysis)")
    assert c["status"] == "ok" or c["retry"] == "rizin"


# --- phase 6: resources, FLOSS per function, dependencies, IOCs ---------------------

def test_go_embed_certificates_and_compressed_data() -> None:
    from docutracex.codeanalysis import resources
    from docutracex.golang import binfmt
    data = CODE["go/sample_go_code.exe"]
    res = resources.scan(data, binfmt.parse(data), "go")
    files = {f["name"]: f for fs in res["embed"] for f in fs["files"]}
    assert set(files) == set(ms.CODE_EMBED)
    assert files["assets/config.json"]["data"] == ms.CODE_EMBED["assets/config.json"]
    assert data[files["assets/config.json"]["offset"]:].startswith(b'{"c2"')
    cert = res["certificates"][0]
    assert cert["type"] == "pem" and "CN=cdn-update.example.net" in cert["subject"] and cert["self_signed"]
    assert [c["type"] for c in res["compressed"]] == ["gzip"] and b"INV-2026-0413" in res["compressed"][0]["data"]
    # nothing in the native sample, and random bytes do not make an embed.FS
    plain = CODE["code/sample_code_loader.exe"]
    assert resources.scan(plain, binfmt.parse(plain), "go") == {"embed": [], "certificates": [], "compressed": [], "scripts": []}


def test_go_dependencies_declared_vs_code() -> None:
    from docutracex.codeanalysis import resources
    bi = {"path": "example.com/agent", "deps": [{"path": "github.com/kbinani/screenshot"}, {"path": "golang.org/x/sys"}]}
    names = ["main.main", "example.com/agent/net.(*C).Send", "golang.org/x/sys/windows.VirtualAlloc",
             "github.com/evil/copied.Run", "runtime.main", "net/http.(*Client).Do"]
    d = resources.go_dependencies(bi, names)
    assert d["with_code"] == ["golang.org/x/sys"] and d["without_code"] == ["github.com/kbinani/screenshot"]
    assert d["undeclared"] == [("github.com/evil/copied", 1)]
    assert resources.go_package("github.com/a/b/pkg.(*T).M") == "github.com/a/b/pkg"


def test_floss_strings_land_on_their_function() -> None:
    full = {"functions": [{"addr": 0x1000, "size": 0x40, "name": "main.decode"},
                          {"addr": 0x2000, "size": 0x10, "name": "main.other"}]}
    n = code_case.attach_floss(full, [{"kind": "stack", "string": "cmd.exe /c whoami", "function": 0x1010},
                                      {"kind": "decoded", "string": "orphan", "function": 0x9000}])
    assert n == 1 and full["functions"][0]["floss"] == [{"value": "cmd.exe /c whoami", "kind": "stack"}]
    assert {s["function"] for s in full["floss"]} == {"main.decode", ""}


@needs_rizin
def test_case_pipeline_resources_and_iocs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import analyze, cases
    from docutracex.config import settings
    from docutracex.storage import CasePaths, read_json

    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    monkeypatch.setattr(settings, "goresym_executable", lambda: None)
    m = cases.create_case(io.BytesIO(CODE["go/sample_go_code.exe"]), "factura.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    paths = CasePaths(m["analysis_id"], cases_dir=tmp_path)
    g = read_json(paths.subresult("golang"))
    assert "_children" not in g
    o = g["objects"][0]
    assert o["code"]["resources"]["embed_files"] == 2 and o["code"]["resources"]["certificates"] == 1
    tree = read_json(paths.subresult("nested"))["tree"]
    kids = {n["decrypted_from"]: n for n in tree}
    assert "go:embed assets/config.json in factura.exe" in kids
    assert all(n.get("source") == "code-resources" for n in tree)
    iocs = {i["value"] for i in read_json(paths.subresult("iocs"))["iocs"]}
    assert {URL, "203.0.113.47", "cdn-update.example.net"} <= iocs
    full = code_case.load(paths.root, o["sha256"], "go")
    assert full["dependencies"]["without_code"] == ["github.com/kbinani/screenshot"]
    assert full["dependencies"]["with_code"] == ["golang.org/x/sys"]              # registry (main.persist)
    assert all("data" not in f for fs in full["resources"]["embed"] for f in fs["files"])


def test_clean_child_detection() -> None:
    from docutracex import golang
    assert golang.clean_child([{"filename": "big.exe", "stored_path": "extracted/x/big.exe", "recipe": ["debloat", "padded"]}]) == "big.exe"
    assert golang.clean_child([{"filename": "u.exe", "stored_path": "e/u.exe", "source": "unpack"}]) == "u.exe"
    assert golang.clean_child([{"filename": "a.txt", "stored_path": "e/a.txt", "recipe": ["zip"]}]) == ""


@needs_rizin
def test_padded_original_is_analysed_in_its_clean_child(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import analyze, cases
    from docutracex.config import settings
    from docutracex.storage import CasePaths, read_json

    pytest.importorskip("debloat")
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(ms.bloated_exe()), "factura.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    code = read_json(CasePaths(m["analysis_id"], cases_dir=tmp_path).subresult("code"))
    orig = next(o for o in code["objects"] if o["original"])
    assert orig["code"]["status"] == "skipped" and orig["code"]["clean_child"]
    child = next(o for o in code["objects"] if not o["original"])
    assert child["code"]["status"] in ("ok", "partial")


# --- phase 8: cryptography -----------------------------------------------------------

def test_crypto_constants_and_custom_base64() -> None:
    from docutracex.codeanalysis import crypto
    from docutracex.golang import binfmt
    data = CODE["go/sample_go_code.exe"]
    names = {c["constant"] for c in crypto.scan_constants(data, binfmt.parse(data))}
    assert {"AES S-box", "SHA-256 round constants"} <= names
    alpha = b"ZYXWVUTSRQPONMLKJIHGFEDCBAzyxwvutsrqponmlkjihgfedcba9876543210+/"
    blob = b"MZ" + b"\x00" * 100 + alpha + b"\x00" * 10
    hits = crypto.scan_constants(blob, binfmt.parse(blob))
    assert [h["algorithm"] for h in hits] == ["Base64 (custom alphabet)"]
    std = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    assert crypto.scan_constants(b"\x00" + std + b"\x00", binfmt.parse(b"\x00")) == []


def test_crypto_static_decryption_primitives() -> None:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    from docutracex.codeanalysis import crypto
    key, iv = bytes(range(32)), bytes(range(16))
    pt, method = crypto._try_decrypt("AES-GCM", ms.CODE_GCM_KEY, ms.CODE_GCM_NONCE, ms.CODE_SEALED)
    assert pt == ms.CODE_CONFIG and "authenticated" in method
    assert crypto._try_decrypt("AES-GCM", key, ms.CODE_GCM_NONCE, ms.CODE_SEALED) is None      # wrong key: tag fails
    p = padding.PKCS7(128).padder()
    msg = b"powershell -enc ... invoice payload"
    e = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = e.update(p.update(msg) + p.finalize()) + e.finalize()
    assert crypto._try_decrypt("AES-CBC", key, iv, ct)[0] == msg
    assert crypto._try_decrypt("RC4", b"secretkey", None, crypto._rc4(b"secretkey", msg))[0] == msg


@needs_rizin
def test_crypto_on_the_go_sample(tmp_path: Path) -> None:
    from docutracex.codeanalysis import _Reader, crypto
    from docutracex.golang import binfmt
    data = CODE["go/sample_go_code.exe"]
    p = tmp_path / "agent.exe"
    p.write_bytes(data)
    names = code_case.go_names(data, detect.identify(data))
    out = tmp_path / "go.json"
    ca.analyze(p, mode="go", names=names, out_file=out, lock_path=tmp_path / "lock")
    full = json.loads(out.read_text())
    r = crypto.analyze(full, data, binfmt.parse(data), _Reader(data), names, "go")
    algos = {a["algorithm"] for a in r["algorithms"]}
    assert {"AES", "SHA-256", "block-cipher modes"} <= algos
    fn = next(f for f in r["functions"] if f["name"] == "main.openConfig")
    assert fn["roles"] == ["decrypt"]
    assert {k["size"] for k in r["keys"] if k["function"] == "main.openConfig"} == {32, 12}
    plain = {x["method"].split(" ")[0]: x for x in r["plaintexts"] if x["function"] != "main.loadSecret"}   # phase 8: KDF
    assert plain["AES-GCM"]["plaintext"] == ms.CODE_CONFIG and plain["AES-GCM"]["status"] == "reconstructed"
    assert plain["XOR"]["plaintext"] == ms.CODE_SECRET and plain["XOR"]["function"] == "main.decryptConfig"


# --- phase 9: capabilities -------------------------------------------------------------

def _fn(name: str, callees: list[str], strings: list[str] = (), addr: int = 0x1000, **kw) -> dict:
    return {"addr": addr, "name": name, "user": True, "callee_names": list(callees), "calls": [],
            "strings": [{"value": s} for s in strings], **kw}


def test_capabilities_need_code_plus_another_signal() -> None:
    from docutracex.codeanalysis import capabilities as caps
    g = {"edges": [], "roots": []}
    only_string = {"functions": [_fn("main.a", [], ["Login Data", "password"])]}
    assert caps.analyze(only_string, g)["capabilities"] == []            # a string alone is never a capability
    one_call = {"functions": [_fn("main.b", ["os/exec.Command"])]}
    assert caps.analyze(one_call, g)["capabilities"] == []               # nor a single call
    both = {"functions": [_fn("main.c", ["os/exec.Command"], ["cmd.exe /c whoami"])]}
    c = caps.analyze(both, g)["capabilities"]
    assert [x["id"] for x in c] == ["cmd_exec"] and c[0]["confidence"] == "medium"
    reach = {"edges": [{"from": 0x10, "to": 0x1000, "kind": "call"}], "roots": [0x10]}
    both["functions"].append(_fn("main.main", [], addr=0x10))
    assert caps.analyze(both, reach)["capabilities"][0]["confidence"] == "high"
    # injection needs two of its APIs; a download needs the write half too
    inj = {"functions": [_fn("fcn.1", ["imp.KERNEL32.dll_VirtualAllocEx", "imp.KERNEL32.dll_WriteProcessMemory"])]}
    assert [x["id"] for x in caps.analyze(inj, g)["capabilities"]] == ["injection"]
    dl = {"functions": [_fn("main.d", ["net/http.Get"], ["https://x.example/a.exe"])]}
    assert "download_write" not in {x["id"] for x in caps.analyze(dl, g)["capabilities"]}


def test_capabilities_contrast_with_capa_and_findings() -> None:
    from docutracex.codeanalysis import capabilities as caps
    full = {"functions": [_fn("main.p", ["golang.org/x/sys/windows/registry.OpenKey", "golang.org/x/sys/windows/registry.Key.SetStringValue"],
                              [r"Software\Microsoft\Windows\CurrentVersion\Run"]),
                          _fn("main.r", ["os/exec.Command", "os/exec.(*Cmd).Run"], ["powershell -enc AAAA"], addr=0x2000)]}
    capa = {"status": "ok", "capabilities": [{"name": "persist via Run registry key", "attack": [{"id": "T1547.001"}]},
                                             {"name": "check for debugger", "attack": [{"id": "T1622"}]}]}
    r = caps.analyze(full, {"edges": [], "roots": []}, capa)
    by = {c["id"]: c for c in r["capabilities"]}
    assert by["run_key"]["capa"] == ["persist via Run registry key"] and by["cmd_exec"]["capa"] == []
    assert r["capa_only"] == [{"attack": "T1622", "name": "check for debugger"}]
    f = caps.findings(r, "x.exe")
    assert [x["rule"] for x in f] == ["code:cap:cmd_exec"]                 # run_key is already capa's finding


@needs_rizin
def test_capabilities_in_the_pipeline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import analyze, cases
    from docutracex.config import settings
    from docutracex.storage import CasePaths, read_json

    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    monkeypatch.setattr(settings, "goresym_executable", lambda: None)
    m = cases.create_case(io.BytesIO(CODE["go/sample_go_code.exe"]), "factura.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    paths = CasePaths(m["analysis_id"], cases_dir=tmp_path)
    g = read_json(paths.subresult("golang"))
    full = code_case.load(paths.root, g["objects"][0]["sha256"], "go")
    by = {c["id"]: c for c in full["capabilities"]["capabilities"]}
    assert {"cmd_exec", "run_key", "http_c2", "decode"} <= set(by)
    assert by["run_key"]["functions"][0]["name"] == "main.persist" and by["run_key"]["attack"] == "T1547.001"
    assert by["http_c2"]["functions"][0]["name"] == "main.beacon"
    assert "dynamic_api" not in by                     # x/sys/windows loading its own DLLs is not the program's doing
    rules = {f["rule"] for f in g["findings"]}
    assert {"code:cap:cmd_exec", "code:cap:run_key"} <= rules


# --- phase 7: Garble literals ----------------------------------------------------------

@pytest.mark.skipif(importlib.util.find_spec("unicorn") is None, reason="unicorn not installed")
def test_garble_literal_emulated_in_a_separate_process() -> None:
    from docutracex.codeanalysis import garble
    from docutracex.golang import binfmt
    data = CODE["go/sample_go_code.exe"]
    names = code_case.go_names(data, detect.identify(data))
    by = {n["name"]: n for n in names}
    lit = by["main.main.func2"]
    full = {"functions": [{"addr": lit["start"], "name": lit["name"], "size": lit["end"] - lit["start"],
                           "callee_names": ["runtime.slicebytetostring"]},
                          {"addr": by["main.persist"]["start"], "name": "main.persist", "size": 32,
                           "callee_names": ["golang.org/x/sys/windows/registry.OpenKey", "runtime.slicebytetostring"]}]}
    assert [f["name"] for f in garble.candidates(full)] == ["main.main.func2"]     # real functions are not emulated
    r = garble.recover(full, data, binfmt.parse(data), names, "go")
    assert r["status"] == "ok" and r["strings"][0]["value"] == ms.CODE_GARBLE_SECRET.decode()
    assert r["strings"][0]["status"] == "reconstructed" and "emulation" in r["strings"][0]["method"]
    assert garble.recover(full, data, binfmt.parse(data), names, "native")["status"] == "skipped"


@needs_rizin
@pytest.mark.skipif(importlib.util.find_spec("unicorn") is None, reason="unicorn not installed")
def test_garble_strings_reach_strings_and_iocs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import analyze, cases
    from docutracex.config import settings
    from docutracex.storage import CasePaths, read_json

    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    monkeypatch.setattr(settings, "goresym_executable", lambda: None)
    m = cases.create_case(io.BytesIO(CODE["go/sample_go_code.exe"]), "factura.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m["analysis_id"])
    paths = CasePaths(m["analysis_id"], cases_dir=tmp_path)
    o = read_json(paths.subresult("golang"))["objects"][0]
    assert o["code"]["resources"]["garble_strings"] == 1
    ov = code_case.overview(code_case.load(paths.root, o["sha256"], "go"))
    assert any(s["source"] == "Garble (emulated)" and s["function"] == "main.main.func2" for s in ov["strings"])
    assert ms.CODE_GARBLE_SECRET.decode() in {i["value"] for i in read_json(paths.subresult("iocs"))["iocs"]}


# --- cache across cases, interface calls ------------------------------------------------

@needs_rizin
def test_code_analysis_cache_across_cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from docutracex import analyze, cases
    from docutracex import codeanalysis as ca_mod
    from docutracex.config import settings
    from docutracex.storage import CasePaths, read_json

    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    monkeypatch.setattr(settings, "goresym_executable", lambda: None)
    data = CODE["code/sample_code_loader.exe"]
    m1 = cases.create_case(io.BytesIO(data), "a.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m1["analysis_id"])
    assert list((tmp_path / code_case.CACHE_DIR).glob("*.native.*.json"))
    monkeypatch.setattr(ca_mod, "analyze", lambda *a, **k: pytest.fail("Rizin must not run again"))
    m2 = cases.create_case(io.BytesIO(data), "b.exe", cases_dir=tmp_path)
    analyze.analyze_case(tmp_path / m2["analysis_id"])
    c = read_json(CasePaths(m2["analysis_id"], cases_dir=tmp_path).subresult("code"))["objects"][0]["code"]
    assert c["status"] == "ok" and c["cached"] is True and c["resources"]["decrypted"] == 1   # enrichment still per case
    monkeypatch.setenv("DOCUTRACEX_CODE_CACHE", "0")
    assert code_case._cache_get(tmp_path / m2["analysis_id"], c["sha256"], "native") is None


@needs_rizin
def test_interface_call_resolved_from_its_itab(tmp_path: Path) -> None:
    from docutracex.codeanalysis import _Reader
    data = CODE["go/sample_go_code.exe"]
    p = tmp_path / "agent.exe"
    p.write_bytes(data)
    names = code_case.go_names(data, detect.identify(data))
    out = tmp_path / "go.json"
    ca.analyze(p, mode="go", names=names, out_file=out, lock_path=tmp_path / "lock")
    full = json.loads(out.read_text())
    full["interface_calls"] = code_case.itab_calls(full, _Reader(data), names)
    by = {f["name"]: f for f in full["functions"]}
    assert full["interface_calls"] == [{"from": by["main.useConfig"]["addr"], "itab": full["interface_calls"][0]["itab"],
                                        "targets": [by["main.(*Config).load"]["addr"]], "methods": ["main.(*Config).load"]}]
    g = code_case.graph(full)
    assert {"from": by["main.useConfig"]["addr"], "to": by["main.(*Config).load"]["addr"], "kind": "interface"} in g["edges"]
    fv = code_case.function_view(full, by["main.useConfig"]["addr"])
    assert fv["interface_targets"][0]["name"] == "main.(*Config).load"


def test_types_implementations() -> None:
    from docutracex.golang import types as go_types
    raw = {"Interfaces": [{"VA": 1, "Str": "main.Loader", "Kind": "Interface", "Reconstructed": "type main.Loader interface {load() error\n}"},
                          {"VA": 2, "Str": "fmt.Stringer", "Kind": "Interface", "Reconstructed": "type fmt.Stringer interface {String() string\n}"}],
           "Types": [{"VA": 3, "Str": "main.Config", "Kind": "Struct", "Reconstructed": "type main.Config struct {\n    C2 string\n}"}]}
    names = [{"name": "main.(*Config).load", "start": 0x10, "user": True}, {"name": "main.Config.String", "start": 0x20, "user": True}]
    by = {t["name"]: t for t in go_types.build(raw, names)["types"]}
    assert sorted(by["main.Config"]["implements"]) == ["fmt.Stringer", "main.Loader"]
    assert by["main.Loader"]["implemented_by"] == ["main.Config"]


def test_notable_modules_embed_kinds_and_crypto_paths() -> None:
    from docutracex.codeanalysis import resources
    from docutracex.golang import binfmt
    assert resources.notable(["github.com/kbinani/screenshot", "github.com/foo/bar"]) == \
        [{"module": "github.com/kbinani/screenshot", "why": "screen capture"}]
    data = CODE["go/sample_go_code.exe"]
    kinds = {f["name"]: f["kind"] for fs in resources.go_embed(data, binfmt.parse(data)) for f in fs["files"]}
    assert kinds == {"assets/config.json": "configuration", "assets/readme.txt": "data"}
    assert resources._embed_kind("x/run.ps1", b"IEX") == "script" and resources._embed_kind("p.tmpl", b"") == "template"
    full = {"summary": {"mode": "go"}, "functions": [{"addr": 1, "name": "main.main", "traits": ["entry"], "calls": [2]},
                                                     {"addr": 2, "name": "main.seal", "calls": []}],
            "crypto": {"functions": [{"name": "main.seal"}], "plaintexts": []}}
    g = code_case.graph(full)
    assert any(p["target"] == 2 and p["path"] == [1, 2] for p in g["paths"])


def test_decompile_all_background_job(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Chunks run in a thread, each chunk is merged and saved; status survives in the batch file."""
    import time as _t
    sha = "ab" * 32
    root = tmp_path / "case"
    f = code_case.result_file(root, sha, "native")
    f.parent.mkdir(parents=True)
    fns = [{"addr": 0x1000 + i, "name": f"fcn.{i}", "user": True, "rank": i + 1, "decompiled": i == 0,
            "decompile_note": "too large for the automatic pass: decompile it on demand" if i % 2 else None}
           for i in range(12)]
    f.write_text(json.dumps({"functions": fns}), encoding="utf-8")
    full = code_case.load(root, sha, "native")
    assert len(code_case.batch_targets(full, "large")) == 6 and len(code_case.batch_targets(full, "all")) == 11
    calls = []

    def fake(path, addrs, **kw):
        calls.append(list(addrs))
        return {a: ({"status": "ok", "code": f"int f_{a:x}(void);", "ops": []} if a != 0x1003
                    else {"status": "failed", "detail": "x"}) for a in addrs}
    monkeypatch.setattr(ca, "decompile_many", fake)
    st = code_case.start_batch(root, tmp_path / "bin", sha, "native", "large")
    assert st["state"] == "running" and st["total"] == 6
    for _ in range(100):
        if code_case.batch_status(root, sha, "native")["state"] == "completed":
            break
        _t.sleep(0.05)
    st = code_case.batch_status(root, sha, "native")
    assert st["state"] == "completed" and (st["done"], st["ok"], st["failed"]) == (6, 5, 1)
    assert [len(c) for c in calls] == [5, 1]
    full = code_case.load(root, sha, "native")
    assert full["decompiled"][str(0x1005)]["status"] == "ok"
    assert code_case.batch_targets(full, "large") == [0x1003]            # only the failure is left
    code_case._jobs.clear()
    assert code_case.batch_status(root, sha, "native")["state"] == "completed"   # from the file


@needs_rizin
def test_decompile_many_real(tmp_path: Path) -> None:
    import binkit as bk
    exe = tmp_path / "a.exe"
    exe.write_bytes(bk.pe(bits=32, gui=False))
    r = ca.decompile_many(exe, [0x401000], mode="native", names=None, lock_path=tmp_path / ".lock")
    assert set(r) == {0x401000} and r[0x401000]["status"] in ("ok", "failed")


# --- Go phase 2 / 5: source lines, build paths, func values ------------------------------

def test_go_source_lines_from_pclntab() -> None:
    data = CODE["go/sample_go_code.exe"]
    names = {n["name"]: n for n in code_case.go_names(data, detect.identify(data))}
    assert names["main.main"]["file"] == f"{ms.GO_CODE_PROJECT}/main.go" and names["main.main"]["line"] == 12
    assert names["main.decryptConfig"]["file"].endswith("/crypto.go")
    assert names["crypto/aes.NewCipher"]["file"].startswith("C:/Program Files/Go/src/crypto/aes/")


def test_go_build_paths() -> None:
    from docutracex.golang import types as go_types
    data = CODE["go/sample_go_code.exe"]
    bp = go_types.build({}, code_case.go_names(data, detect.identify(data)))["build_paths"]
    assert bp == {"users": ["facturacion"], "project_dirs": [ms.GO_CODE_PROJECT], "trimpath": False}
    assert go_types.build_paths(["fmt/print.go", "example.com/invoicesync/main.go"])["trimpath"] is True


@pytest.mark.skipif(not importlib.util.find_spec("shutil") or not __import__("shutil").which("go"),
                    reason="Go toolchain not installed")
def test_go_source_lines_real_build(tmp_path: Path) -> None:
    import subprocess
    (tmp_path / "go.mod").write_text("module example.com/invoicesync\n\ngo 1.21\n")
    (tmp_path / "main.go").write_text('package main\n\nimport "fmt"\n\nfunc main() {\n\tfmt.Println("factura 2026-0187")\n}\n')
    subprocess.run(["go", "build", "-o", "inv"], cwd=tmp_path, check=True, capture_output=True,
                   env={**__import__("os").environ, "CGO_ENABLED": "0", "GOFLAGS": ""})
    data = (tmp_path / "inv").read_bytes()
    names = {n["name"]: n for n in code_case.go_names(data, detect.identify(data))}
    assert names["main.main"]["file"] == f"{tmp_path.as_posix()}/main.go" and names["main.main"]["line"] == 5


@needs_rizin
def test_func_value_call_resolved(tmp_path: Path) -> None:
    from docutracex.codeanalysis import _Reader
    data = CODE["go/sample_go_code.exe"]
    p = tmp_path / "agent.exe"
    p.write_bytes(data)
    names = code_case.go_names(data, detect.identify(data))
    out = tmp_path / "go.json"
    ca.analyze(p, mode="go", names=names, out_file=out, lock_path=tmp_path / "lock")
    full = json.loads(out.read_text())
    full["closure_calls"] = code_case.closure_calls(full, _Reader(data), names)
    full["interface_calls"] = code_case.itab_calls(full, _Reader(data), names)
    by = {f["name"]: f for f in full["functions"]}
    hook, beacon = by["main.runHook"]["addr"], by["main.beacon"]["addr"]
    assert full["closure_calls"] == [{"from": hook, "targets": [beacon], "names": ["main.beacon"]}]
    assert [ic["methods"] for ic in full["interface_calls"]] == [["main.(*Config).load"]]   # funcval not an itab slot
    assert {"from": hook, "to": beacon, "kind": "closure"} in code_case.graph(full)["edges"]
    fv = code_case.function_view(full, hook)
    assert fv["closure_targets"] == [{"addr": beacon, "name": "main.beacon"}] and fv["file"].endswith("/main.go")


def test_first_pass_over_budget_stops_the_analysis(tmp_path, monkeypatch):
    """A 5 MB native PE whose analysis ran out of time: every later step re-runs the same
    analysis prelude with the rest of the hard limit (21 minutes in a real case) — stop instead."""
    import docutracex.codeanalysis as ca
    from docutracex.codeanalysis import rz
    monkeypatch.setattr(ca, "available", lambda: True)
    monkeypatch.setattr(rz, "executable", lambda: tmp_path / "rizin")
    monkeypatch.setattr(rz, "version", lambda exe=None: "rizin test")
    monkeypatch.setattr(rz, "run", lambda *a, **k: {"outputs": {"afl": '[{"name": "entry0", "offset": 4198400, "size": 9}]'},
                                                    "killed": "time limit (240 s)"})

    def no_more(*_a, **_k):
        raise AssertionError("rizin run again after the budget was spent")
    monkeypatch.setattr(rz, "run_groups", no_more)
    b = tmp_path / "x.exe"
    b.write_bytes(b"MZ" + b"\0" * 1024)
    s = ca.analyze(b, mode="native", names=None, out_file=tmp_path / "x.json", lock_path=tmp_path / "lock")
    assert any("stopped" in w for w in s["warnings"])
    assert s["functions_total"] == 0


def test_pdata_lists_functions_no_call_reaches() -> None:
    """x64 PE without symbols: the functions come from its exception directory (.pdata), chained entries
    skipped; anything that is not a PE32+ gives none."""
    data = CODE["code/sample_stripped_x64_pdata.exe"]
    starts = ca.pe_function_starts(data)
    assert len(starts) == 5 and starts == sorted(starts) and all(a >= 0x140001000 for a in starts)
    assert ca.pe_function_starts(b"MZ" + b"\0" * 200) == [] and ca.pe_function_starts(b"\x7fELF") == []
    # a packed program keeps the directory pointing at bytes that only exist once unpacked: not trusted
    import struct
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    rva, size = struct.unpack_from("<II", data, pe + 24 + 112 + 3 * 8)
    sec = max((va, raw) for va, raw in ((struct.unpack_from("<I", data, pe + 24 + 240 + 40 * i + 12)[0],
                                         struct.unpack_from("<I", data, pe + 24 + 240 + 40 * i + 20)[0])
                                        for i in range(struct.unpack_from("<H", data, pe + 6)[0])) if va <= rva)
    off = sec[1] + rva - sec[0]
    junk = bytearray(data)
    junk[off:off + size] = bytes((i * 151 + 7) & 0xFF for i in range(size))
    assert ca.pe_function_starts(bytes(junk)) == []


def test_leaf_functions_without_pdata_are_found_by_their_calls() -> None:
    """A leaf function has no .pdata entry: the call to it finds it. Padding, a target outside the code, an import's
    stub, code a .pdata function already covers and a target in the middle of something are not functions."""
    import struct

    from docutracex import pefuncs
    data = ms.protector_layout_exes()["sample_codevirtualizer_layout.exe"]
    base = struct.unpack_from("<Q", data, struct.unpack_from("<I", data, 0x3C)[0] + 24 + 24)[0]
    assert pefuncs.leaf_starts(data) == [0x1050, 0x1060]
    assert ca.pe_function_starts(data) == [base + a for a in (0x1000, 0x1010, 0x1020, 0x1030, 0x1050, 0x1060)]
    at = data.index(b"\x48\x83\xec\x28\xe8") + 5                # the first call's displacement (its next: 0x1039)
    for target in (0x1010, 0x1058, 0x1048, 0x1062, 0x9000, 0x0800):
        other = bytearray(data)
        struct.pack_into("<i", other, at, target - 0x1039)
        assert pefuncs.leaf_starts(bytes(other)) == [0x1060], hex(target)
    stub = bytearray(data)
    stub[at - 5 + 0x20:at - 5 + 0x22] = b"\xff\x25"              # 0x1050 becomes jmp [import]
    assert pefuncs.leaf_starts(bytes(stub)) == [0x1060]
    for junk in (b"", b"MZ", b"MZ" + b"\0" * 200, b"\x7fELF", data[:0x200], CODE["go/sample_go_code.exe"][:0x300]):
        assert pefuncs.leaf_starts(junk) == []


def test_virtualised_functions_are_marked() -> None:
    data = ms.protector_layout_exes()["sample_codevirtualizer_layout.exe"]
    protected, got = ca.virtualised_functions(Path("x.exe"), data)
    assert protected
    assert sorted(a & 0xFFFF for a in got) == [0x1000, 0x1010, 0x1020, 0x1050]
    label = next(iter(got.values()))
    code = ca.with_vm_note("void f(void)\n{\n}", label)
    assert "virtualised by Oreans CodeVirtualizer" in code and "only the way into its virtual machine" in code
    assert ca.with_vm_note(code, label) == code and ca.with_vm_note("x", None) == "x"          # once, and only these
    assert "where this reads as" in ca.vm_note("VMProtect 3.x")          # Kuna may undo VMProtect
    done = "void f(void) // warn: devirtualize: VM-protected function recovered (9 nodes, 90 instructions, 3 rounds)"
    part = done + ", warn: devirtualize: incomplete: 1 unresolved computed jump"
    assert "Kuna rebuilt its code from the virtual machine" in ca.with_vm_note(done, "VMProtect 3.x")
    assert "Kuna rebuilt only part of its code" in ca.with_vm_note(part, "VMProtect 3.x")
    assert ca.virtualised_functions(Path("x"), b"\x7fELF") == ca.virtualised_functions(Path("x"), b"MZ") == ("", {})
    assert ca.virtualised_functions(Path("x"), CODE["code/sample_stripped_x64_pdata.exe"]) == ("", {})


def test_apis_of_a_rebuilt_function_are_its_callees() -> None:
    code = "void f(void) // warn: devirtualize: VM-protected function recovered (9 nodes)\n{\n  if (WinHttpReadData(a0)) sub_1(b);\n}"
    fs = [{"addr": 1, "name": "fcn.1", "virtualised": "VMProtect 3.x", "callee_names": []},
          {"addr": 2, "name": "fcn.2", "callee_names": []}]
    apis = [{"name": "WinHttpReadData", "lib": "WINHTTP.dll", "used_by": []}, {"name": "ReadData", "lib": "X.dll", "used_by": []}]
    dec = {"1": {"code": code}, "2": {"code": code}}
    assert ca._apis_of_rebuilt(fs, dec, apis) == 1 and ca._apis_of_rebuilt(fs, dec, apis) == 0
    assert fs[0]["callee_names"] == ["imp.WINHTTP.dll_WinHttpReadData"] and fs[1]["callee_names"] == []
    assert [a["used_by"] for a in apis] == [["fcn.1"], []]


@needs_rizin
def test_virtualised_program_devirtualises_its_own_functions_one_by_one(tmp_path: Path, monkeypatch) -> None:
    """The protector is known by its sections: Kuna gets the program's functions, never the virtual machine's, one
    per run, however few of the regions Rizin walks look like junk; the machine's code is not in the list."""
    from docutracex.codeanalysis import kuna
    asked: list[int] = []

    def fake(path, addrs, *, per_fn_s, deadline, batch):
        asked.extend(addrs)
        assert batch == 1
        return {a: {"status": "ok", "code": "void f(void);"} for a in addrs}
    monkeypatch.setattr(kuna, "executable", lambda: tmp_path / "kuna")
    monkeypatch.setattr(kuna, "deobfuscation", lambda: "devirtualize")
    monkeypatch.setattr(kuna, "version", lambda: "9.1")
    monkeypatch.setattr(kuna, "decompile", fake)
    data = ms.protector_layout_exes()["sample_codevirtualizer_layout.exe"]
    p = tmp_path / "factura.exe"
    p.write_bytes(data)
    out = tmp_path / "code.json"
    ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tmp_path / "lock")
    own = ca._first_exec_range(data)
    assert asked and all(own[0] <= a < own[1] for a in asked)
    # the list is the program's function table, no more and no less: no piece of the virtual machine
    assert sorted(f["addr"] for f in json.loads(out.read_text())["functions"]) == sorted(ca.pe_function_starts(data))


@needs_rizin
def test_what_kuna_made_of_each_virtualised_function_is_told(tmp_path: Path, monkeypatch) -> None:
    """Rebuilt, refused, junk or not reached: never another decompiler's reading of the junk left at the address."""
    from docutracex.codeanalysis import kuna
    ok = ("void f(void) // warn: devirtualize: VM-protected function recovered (9 nodes, 90 instructions, 3 rounds)\n"
          "{\n  while (\"rror 0187\"[i]) i++;\n  g(\"error 0187\", i);\n}")

    def fake(path, addrs, *, per_fn_s, deadline, batch):
        by = {a & 0xFFFF: a for a in addrs}
        return {by[0x1000]: {"status": "ok", "code": ok},
                by[0x1010]: {"status": "failed", "detail": "kuna did not finish (time limit)"},
                by[0x1020]: {"status": "ok", "code": "void f(void)\n{\n  halt_baddata();\n}"},
                by[0x1060]: {"status": "ok", "code": ok.replace("0187", "0188")}}          # its jump was not seen
    monkeypatch.setattr(kuna, "executable", lambda: tmp_path / "kuna")
    monkeypatch.setattr(kuna, "deobfuscation", lambda: "devirtualize")
    monkeypatch.setattr(kuna, "version", lambda: "9.1")
    monkeypatch.setattr(kuna, "decompile", fake)
    p = tmp_path / "factura.exe"
    p.write_bytes(ms.protector_layout_exes()["sample_codevirtualizer_layout.exe"])
    out = tmp_path / "code.json"
    s = ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tmp_path / "lock")
    full = json.loads(out.read_text())
    by = {f["addr"] & 0xFFFF: f for f in full["functions"]}
    dec = {int(a) & 0xFFFF: d for a, d in full["decompiled"].items()}
    assert "Kuna rebuilt its code" in dec[0x1000]["code"]
    assert dec[0x1010]["status"] == "failed" and "time limit" in dec[0x1010]["detail"]
    assert dec[0x1020]["status"] == "failed" and "only the way into it" in dec[0x1020]["detail"]
    assert 0x1050 not in dec and "ran out" in by[0x1050]["decompile_note"]
    assert "virtualised" in by[0x1060]["traits"] and "virtualised" not in by[0x1030]["traits"]
    texts = [x["value"] for x in full["strings"]]
    assert "error 0187" in texts and "rror 0187" not in texts              # a rebuilt strlen reads from the 2nd letter
    assert any("Kuna did not get to 2 of the 6" in w for w in s["warnings"]), s["warnings"]


def test_on_demand_pseudocode_of_a_virtualised_function_says_so(tmp_path: Path, monkeypatch) -> None:
    sha = "ab" * 32
    f = code_case.result_file(tmp_path, sha, "native")
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_text(json.dumps({"functions": [{"addr": 1, "virtualised": "VMProtect 3.x"}, {"addr": 2}]}))
    monkeypatch.setattr(code_case, "_decompile", lambda *a, **k: {x: {"status": "ok", "code": "void f(void);"} for x in (1, 2)})
    assert "virtualised by VMProtect" in code_case.decompile_on_demand(tmp_path, tmp_path, sha, "native", 1)["code"]
    assert code_case.decompile_on_demand(tmp_path, tmp_path, sha, "native", 2)["code"] == "void f(void);"
    saved = code_case.load(tmp_path, sha, "native")["decompiled"]
    assert saved["1"]["code"].count("virtualised by") == 1 and "virtualised" not in saved["2"]["code"]


@needs_rizin
def test_native_engine_reads_leaf_and_marks_virtualised(tmp_path: Path) -> None:
    p = tmp_path / "factura.exe"
    p.write_bytes(ms.protector_layout_exes()["sample_codevirtualizer_layout.exe"])
    out = tmp_path / "code.json"
    ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tmp_path / "lock")
    full = json.loads(out.read_text())
    by = {f["addr"] & 0xFFFF: f for f in full["functions"]}
    assert {0x1030, 0x1050, 0x1060} <= set(by)
    assert "virtualised" in by[0x1050]["traits"] and "virtualised" not in by[0x1060]["traits"]
    assert "Factura 2026-0187" in {s["value"] for s in full["strings"]}


@needs_rizin
def test_native_engine_finds_functions_reached_through_pointers(tmp_path: Path) -> None:
    p = tmp_path / "factura.exe"
    p.write_bytes(CODE["code/sample_stripped_x64_pdata.exe"])
    out = tmp_path / "code.json"
    s = ca.analyze(p, mode="native", names=None, out_file=out, lock_path=tmp_path / "lock")
    assert s["status"] == "ok" and s["functions_total"] == 5, s       # aa alone: entry0 only
    full = json.loads(out.read_text())
    seen = {st["value"] for st in full["strings"]}
    assert {"http://cdn-update.example.net/factura-2026-0187.bin", "%TEMP%\\factura_2026-0187.exe",
            "Factura 2026-0187"} <= seen


def test_calls_hidden_behind_ret_are_undone(tmp_path: Path) -> None:
    """Perses-style mutation: every call / import call / jump of the moved code is a 'ret' into an address
    built from constants and the PEB's image base. The emulated stubs are rewritten as plain call /
    call [slot] / jmp in a copy, same addresses, so the code reads as it was written."""
    import struct

    from docutracex.codeanalysis import demutate
    data = ms.perses_style_calls_exe()
    ps = demutate.patches(data)
    assert sorted(k for *_, k in ps) == ["call", "import", "jmp"]
    for _off, new, kind in ps:
        if kind == "call":
            assert new[-5] == 0xE8 and set(new[:-5]) <= {0x90}     # a call last: same return address
        if kind == "import":
            assert new[-6:-4] == b"\xff\x15"
        if kind == "jmp":
            assert new[0] == 0xE9
    entry = next(new for off, new, k in ps if k == "jmp")                 # the entry point, into .perses
    assert struct.unpack_from("<i", entry, 1)[0] > 0
    # nothing to undo in an ordinary program
    assert demutate.patches(ms.code_obfuscation_exes()["sample_rewritten_after_link.exe"]) == []
    src = tmp_path / "p.exe"
    src.write_bytes(data)
    alt, counts = demutate.patched(src)
    assert alt is not None and counts == {"call": 1, "import": 1, "jmp": 1}
    assert alt.read_bytes() != data and len(alt.read_bytes()) == len(data)


@needs_rizin
def test_ret_hidden_calls_analysed_through(tmp_path: Path) -> None:
    src = tmp_path / "p.exe"
    src.write_bytes(ms.perses_style_calls_exe())
    out = tmp_path / "n.json"
    s = ca.analyze(src, mode="native", names=None, out_file=out, lock_path=tmp_path / "l")
    assert s.get("demutated") == {"call": 1, "import": 1, "jmp": 1}
    d = json.loads(out.read_text())
    assert any("cdn-update.example.net" in x["value"] for x in d["strings"])
    assert any(a["name"] == "ExitProcess" and a["used_by"] for a in d["apis"])


def test_decompiled_literals_and_peb_import_slots() -> None:
    """Kuna folds what the disassembly hides: its string literals join the function's strings and an import
    reached through the PEB's image base is named and counted as a use."""
    import struct
    data = bytearray(ms.perses_style_calls_exe())
    reader = ca._Reader(bytes(data))
    base = struct.unpack_from("<Q", data, struct.unpack_from("<I", data, 0x3C)[0] + 24 + 24)[0]
    f = {"addr": 0x1000, "name": "fcn.1000", "strings": []}
    dec = {"4096": {"engine": "kuna", "code": 'x = (**(void (**)(char *))(teb->ProcessEnvironmentBlock->'
                                              'ImageBaseAddress + 0x2020))("cdn-update.example.net\\x41\\n");'}}
    apis = [{"name": "WinExec", "plt": base + 0x2020, "used_by": []}]
    ca._from_decompiled([f], dec, apis, reader)
    assert f["strings"][0]["value"] == "cdn-update.example.netA\n"           # C escapes read back
    assert "/* WinExec */" in dec["4096"]["code"] and apis[0]["used_by"] == ["fcn.1000"]


def test_ret_hidden_call_undoing_is_bounded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The emulation pass cannot be made to cost much: a forged SizeOfImage, an oversize file or the time
    limit leave the file as it is, and a copy taken away (an antivirus) falls back to the original."""
    import struct

    from docutracex.codeanalysis import demutate
    data = ms.perses_style_calls_exe()
    opt = struct.unpack_from("<I", data, 0x3C)[0] + 24
    forged = bytearray(data)
    struct.pack_into("<I", forged, opt + 56, 0xFFFFF000)                   # SizeOfImage: 4 GB
    assert demutate.patches(bytes(forged)) == []
    assert demutate.patches(data[:0x100]) == []                            # truncated
    monkeypatch.setattr(demutate, "TIME_S", -1.0)
    assert demutate.patches(data) == []
    monkeypatch.setattr(demutate, "TIME_S", 60.0)
    src = tmp_path / "p.exe"
    src.write_bytes(data)
    monkeypatch.setattr(demutate, "MAX_FILE", 100)
    assert demutate.patched(src) == (None, {})
    monkeypatch.setattr(demutate, "MAX_FILE", 64 << 20)
    gone = tmp_path / "gone.exe"
    monkeypatch.setattr(demutate, "patched", lambda p: (gone, {"call": 1}))
    assert ca._work_copy(src) == (src, {})


def test_ret_hidden_call_emulation_runs_in_its_own_process(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Unicorn (GPL-2) is never imported by DocuTraceX itself, and a crash of the emulator ends the child,
    not the analysis: the file is then analysed as it is."""
    import subprocess
    import sys

    from docutracex.codeanalysis import demutate
    data = ms.perses_style_calls_exe()
    assert sorted(k for *_, k in demutate.patches(data)) == ["call", "import", "jmp"]
    sample = tmp_path / "p.exe"
    sample.write_bytes(data)
    code = ("import sys; sys.path.insert(0, %r); from pathlib import Path; from docutracex.codeanalysis import "
            "demutate; n = len(demutate.patches(Path(%r).read_bytes())); print(n, 'unicorn' in sys.modules)"
            % (str(Path(ca.__file__).parents[2]), str(sample)))
    assert subprocess.run([sys.executable, "-c", code], capture_output=True, text=True).stdout.split() == ["3", "False"]
    crash = Path(demutate.__file__).with_name("_crash_emu_test.py")
    crash.write_text("import os\nos.abort()\n")
    try:
        monkeypatch.setattr(demutate, "_SCRIPT", crash)
        assert demutate.patches(data) == []
    finally:
        crash.unlink()


def test_alcatraz_style_instruction_mutation_is_folded(tmp_path: Path) -> None:
    """lea + pushf/sub/popf, mov + pushf/not/add/xor/rol/popf and the overlapping jmp $-1 into an import
    call are folded back, byte for byte, in the section the obfuscator added; the program's own code and
    a clean build are left alone."""
    import struct

    from docutracex.codeanalysis import demutate, peephole
    data = ms.alcatraz_style_mutation_exe()
    folds = {k: (o, b) for o, b, k in demutate._folds(data)}
    assert set(folds) == {"lea", "constant", "overlap"}
    o, b = folds["constant"]
    assert b[0] == 0xBA and struct.unpack_from("<I", b, 1)[0] == 8443 and set(b[5:]) == {0x90}
    o, b = folds["lea"]
    assert b[:3] == b"\x48\x8d\x0d" and set(b[7:]) == {0x90}
    rva = o - next(s.PointerToRawData - s.VirtualAddress for s in __import__("pefile").PE(data=data).sections
                   if s.PointerToRawData <= o < s.PointerToRawData + s.SizeOfRawData)
    url = data.find(b"http://cdn-update.example.net/")
    pe = __import__("pefile").PE(data=data)
    assert rva + 7 + struct.unpack_from("<i", b, 3)[0] == pe.get_rva_from_offset(url)
    assert folds["overlap"][1] == b"\x90"
    # a block whose arithmetic is not whole leaves the value alone; nothing in a clean build
    half = b"\xb9\x26\x51\x33\x0b\x66\x9c\xf7\xd1\x66\x9d\x66\x9c\xf7\xd1" + b"\x90" * 20
    assert peephole._mov(half, 0)[1][:5] == b"\xb9" + struct.pack("<I", ~0x0b335126 & 0xFFFFFFFF)
    assert demutate._folds(ms.code_obfuscation_exes()["sample_rewritten_after_link.exe"]) == []
    src = tmp_path / "a.exe"
    src.write_bytes(data)
    alt, counts = demutate.patched(src)
    assert counts == {"lea": 1, "constant": 1, "overlap": 1, "flattening": 2}
    # the dispatcher is bypassed: entry -> block A -> block B, each a direct jmp now
    flat = demutate._unflatten(data)
    assert len(flat) == 2 and all(b[0] == 0xE9 and set(b[5:]) <= {0xCC} for _o, b, _k in flat)
    # a block that jumps to a dispatcher without the state it sets is left alone
    assert peephole.flattening(b"\x50\x66\x9c\xb8\x07\0\0\0\xe9\0\0\0\0" + b"\x3d\x01\0\0\0\x75\x08\x66\x9d\x58"
                               b"\xe9\0\0\0\0" + b"\x3d\x02\0\0\0\x75\x08\x66\x9d\x58\xe9\0\0\0\0" + b"\xcc" * 20, 0) == []


def test_a_packed_program_has_its_original_functions_found_by_their_prologues(tmp_path: Path) -> None:
    """Enigma-style: the entry point is the loader's and jumps to an address it decodes from its own data, and
    .pdata is gone — the original code section's prologues give the program's functions back. An unpacked
    build (entry in its code section) and a protector that keeps .pdata are left alone."""
    data = ms.enigma_style_packed_exe()
    assert ca.prologue_starts(data) == [0x140001000, 0x140001020]
    assert ca.prologue_starts(ms.code_obfuscation_exes()["sample_rewritten_after_link.exe"]) == []
    assert ca.prologue_starts(ms.perses_style_calls_exe()) == []          # its entry is in its code section
    assert ca.prologue_starts(b"MZ" + b"\0" * 200) == []
    if not ca.available():
        return
    src = tmp_path / "e.exe"
    src.write_bytes(data)
    out = tmp_path / "n.json"
    ca.analyze(src, mode="native", names=None, out_file=out, lock_path=out.with_suffix(".lock"))
    d = json.loads(out.read_text())
    assert any("loader's" in w for w in d["summary"]["warnings"])
    assert 0x140001000 in {f["addr"] for f in d["functions"]}
    assert "http://cdn-update.example.net/factura-2026-0187.bin" in {s.get("value") for s in d["strings"]}
