"""Rust binaries: the compiler, the crates (and what they say the binary does), the build
machine's user and the project's paths, read from the source paths rustc leaves in — even
with the strings glued together, as Rust keeps them."""

from __future__ import annotations

import sys
from pathlib import Path

from docutracex import rustmeta

ROOT = Path(__file__).resolve().parent.parent
REG = "C:\\Users\\builder\\.cargo\\registry\\src\\index.crates.io-6f17d22bba15001f\\"


def _glued(*parts: str) -> bytes:
    return b"".join(p.encode() for p in parts)


def test_reads_compiler_crates_user_and_project_from_glued_strings() -> None:
    data = b"MZ\x90\x00" + _glued(
        "/rustc/79e9716c980570bfd1f666e3b16ac583f0168962/library/std/src/panicking.rs",
        "https://facturas-cdn.example/gate.php",                      # a URL glued right before a path
        REG + "reqwest-0.11.27\\src\\async_impl\\client.rs",
        REG + "obfstr-0.4.3\\src\\lib.rs",
        REG + "aes-gcm-0.10.3\\src\\aes.rs",
        "Mozilla/5.0",
        "C:\\Users\\builder\\proyectos\\factura-loader\\src\\main.rs",
        "src\\modules\\exfil.rs",                                      # relative, glued after the previous .rs
        "/home/dev/.cargo/git/checkouts/screenshots-rs-1a2b3c4d5e6f7a8b/abc1234/src/lib.rs",
        ".rsrc", "called `Option::unwrap()` on a `None` value")
    r = rustmeta.analyze_bytes(data)
    assert r["rustc_commit"] == "79e9716c980570bfd1f666e3b16ac583f0168962"
    assert {c["name"]: c["versions"] for c in r["crates"]} == {"reqwest": ["0.11.27"], "obfstr": ["0.4.3"],
                                                                 "aes-gcm": ["0.10.3"]}
    assert r["roles"]["string obfuscation"] == ["obfstr"] and r["roles"]["encryption"] == ["aes-gcm"]
    assert r["git_dependencies"] == ["screenshots-rs@1a2b3c4d5e6f7a8b"]
    assert r["build_users"] == ["builder", "dev"]
    assert r["project_paths"] == ["C:\\Users\\builder\\proyectos\\factura-loader\\src\\main.rs", "src\\modules\\exfil.rs"]
    assert r["projects"] == ["factura-loader"]


def test_not_rust_is_none() -> None:
    assert rustmeta.analyze_bytes(b"MZ" + b"C:\\Users\\x\\proj\\src\\main.c\x00kernel32.dll") is None


def test_findings() -> None:
    def finding(rule, sev, title, loc, detail="", attack=""):  # noqa: ANN001, ANN202
        return {"rule": rule, "severity": sev, "title": title, "detail": detail}
    info = {"rustc_version": "1.74.0", "crates": [{"name": "reqwest"}, {"name": "obfstr"}, {"name": "aes-gcm"}],
            "roles": {"HTTP / network client": ["reqwest"], "string obfuscation": ["obfstr"], "encryption": ["aes-gcm"]},
            "build_users": ["builder"], "projects": ["factura-loader"]}
    got = {(f["rule"], f["severity"]): f for f in rustmeta.findings(info, "x.exe", finding)}
    assert ("pe_rust_binary", "info") in got and "rustc 1.74.0" in got[("pe_rust_binary", "info")]["title"]
    assert "string obfuscation" in got[("pe_rust_crates_capabilities", "medium")]["title"]
    assert ("pe_rust_crates_capabilities", "low") in got                  # HTTP + encryption
    assert "builder" in got[("pe_rust_build_user", "info")]["title"]


def test_pe_triage_on_the_sample() -> None:
    sys.path.insert(0, str(ROOT / "scripts"))
    import zipcrypto

    from docutracex.parsers import pe
    data = zipcrypto.read(ROOT / "samples" / "samples.zip", "windows-pe/sample_rust_strings.exe")
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "sample_rust_strings.exe"
        p.write_bytes(data)
        res = pe.analyze(p, "sample_rust_strings.exe")
    item = res["items"][0] if "items" in res else res
    r = item["rust"]
    assert {c["name"] for c in r["crates"]} == {"reqwest", "obfstr", "aes-gcm", "sysinfo"}
    assert r["build_users"] == ["builder"] and r["projects"] == ["factura-loader"]
    rules = {f["rule"] for f in item["findings"]}
    assert {"pe_rust_binary", "pe_rust_crates_capabilities", "pe_rust_build_user"} <= rules


def test_elf_triage_on_the_linux_sample(tmp_path: Path) -> None:
    """A Rust ELF (a Linux locker's shape) gets the same Rust tab and native_rust_* findings."""
    sys.path.insert(0, str(ROOT / "scripts"))
    import zipcrypto

    from docutracex.parsers import msi
    p = tmp_path / "sample_rust_elf"
    p.write_bytes(zipcrypto.read(ROOT / "samples" / "samples.zip", "linux-elf/sample_rust_elf"))
    item = msi.analyze_native(p, "sample_rust_elf")
    r = item["rust"]
    assert {c["name"] for c in r["crates"]} == {"tokio", "chacha20poly1305", "walkdir", "teloxide"}
    assert r["build_users"] == ["dev"] and r["projects"] == ["nas-locker"]
    assert r["roles"]["chat / C2 channel"] == ["teloxide"]
    titles = {(f["rule"], f["detail"]) for f in item["findings"]}
    assert {f["tool"] for f in item["findings"] if "rust" in f["rule"]} == {"native"}
    assert ("native_rust_crates_capabilities",
            "Rust crates for encryption and walking the file system (the shape of a locker)") in titles
    assert any(rule == "native_rust_build_user" for rule, _ in titles)
    assert not any(rule.startswith("pe_rust") for rule, _ in titles)


def test_case_routes_the_rust_elf(tmp_path: Path, monkeypatch) -> None:  # noqa: ANN001
    """End to end: a case of the ELF has the Rust data in the Binary result."""
    import io
    sys.path.insert(0, str(ROOT / "scripts"))
    import zipcrypto

    from docutracex import cases, tasks
    from docutracex.config import settings
    from docutracex.storage import CasePaths, read_json
    monkeypatch.setattr(settings, "cases_dir", tmp_path / "cases")
    (tmp_path / "cases").mkdir()
    data = zipcrypto.read(ROOT / "samples" / "samples.zip", "linux-elf/sample_rust_elf")
    m = cases.create_case(io.BytesIO(data), "sample_rust_elf", cases_dir=tmp_path / "cases")
    t = tasks.manager.submit("analyze", m["analysis_id"], "sample_rust_elf", cases_dir=tmp_path / "cases")
    import time
    for _ in range(600):
        if tasks.manager.get(t.id)["state"] in (tasks.COMPLETED, tasks.FAILED):
            break
        time.sleep(0.1)
    res = read_json(CasePaths(m["analysis_id"], cases_dir=tmp_path / "cases").subresult("msi"))
    assert res["items"][0]["rust"]["projects"] == ["nas-locker"]


def test_std_dependencies_are_not_the_project() -> None:
    """Recent Rust for Windows keeps std's own crates under /cargo/registry/<hash>\\: not the author's sources."""
    data = (b"\x00/cargo/registry/25cdd57fae9f0462\\gimli-0.34.0\\src\\read\\line.rs\x00src/main.rs\x00"
            b"/usr/local/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/ureq-2.12.1/src/agent.rs\x00")
    info = rustmeta.analyze_bytes(data)
    assert info["project_paths"] == ["src/main.rs"] and info["projects"] == []
    assert [c["name"] for c in info["crates"]] == ["ureq"]
