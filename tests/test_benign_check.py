"""The false-positive check itself: the comparison and the list of files. No network."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("benign_check", ROOT / "scripts" / "benign_check.py")
bc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bc)


def _got(high: list[str], error: str = "") -> dict:
    return {"high": high, "medium": ["x:m"], "why": {r: "a | b\nc" for r in high}, "seconds": 1, **({"error": error} if error else {})}


def test_only_new_high_findings_and_errors_fail() -> None:
    d = bc.compare({"a": ["s:known", "s:old"]}, {"a": _got(["s:known", "s:wide"]), "b": _got([]), "c": _got([], "Timeout")})
    assert d["new"] == [("a", "s:wide", "a | b\nc")] and d["gone"] == [("a", "s:old")] and d["errors"] == [("c", "Timeout")]
    text = bc.report(d, {"a": _got(["s:wide"]), "b": _got([])})
    assert "2 files analysed, 1 with" in text and "| `a` | `s:wide` | a / b c |" in text and "`x:m`: 2" in text


def test_a_file_that_changed_is_not_analysed(tmp_path, monkeypatch) -> None:
    good = b"hola"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("x/a.txt", good)
    pack, h = buf.getvalue(), hashlib.sha256(good).hexdigest()
    web = {"https://a.example/b%20c.txt": good, "https://a.example/p.zip": pack}
    monkeypatch.setattr(bc, "_get", web.__getitem__)
    src = {"sources": [{"name": "g", "base": "https://a.example/", "files": {"txt": {"b c.txt": h}}},
                       {"name": "p", "archive": "https://a.example/p.zip", "sha256": hashlib.sha256(pack).hexdigest(), "files": {"zip": {"x/a.txt": h}}}]}
    assert {k: v.read_bytes() for k, v in bc.download(src, tmp_path / "1", set()).items()} == {"g/b c.txt": good, "p/x/a.txt": good}
    assert list(bc.download(src, tmp_path / "1", {"txt"})) == ["g/b c.txt"]
    assert bc.names({"sources": [{**src["sources"][0], "suffix": {"txt": ".eml"}}]}) == {"g/b c.txt": "b c.txt.eml"}
    src["sources"][0]["files"]["txt"]["b c.txt"] = "0" * 64
    with pytest.raises(ValueError, match="SHA-256"):
        bc.download(src, tmp_path / "2", {"txt"})


def test_the_list_is_well_formed() -> None:
    src = json.loads((ROOT / "tests" / "benign" / "sources.json").read_text("utf-8"))["sources"]
    ids = {f"{s['name']}/{p}" for s in src for files in s["files"].values() for p in files}
    assert len(ids) > 250 and all((s.get("base") or s.get("archive")).startswith("https://") for s in src)
    assert set(json.loads((ROOT / "tests" / "benign" / "expected.json").read_text("utf-8"))) <= ids
