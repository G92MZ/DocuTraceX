"""Script RATs (Houdini / WSH RAT): the C2 is the URL the script POSTs to, resolved by the script analysis."""

from __future__ import annotations

import json
from pathlib import Path

from docutracex.c2 import script_rats


def _case(tmp_path: Path, downloads: list[dict]) -> Path:
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "javascript.json").write_text(json.dumps(
        {"scripts": [{"origin": "invoice.js", "resolution": {"downloads": downloads}}]}), encoding="utf-8")
    return tmp_path


def test_protocol_urls_become_the_c2(tmp_path: Path) -> None:
    root = _case(tmp_path, [{"url": "http://cdn-update-net.example:7744/is-ready", "method": "MSXML2.XMLHTTP post"},
                            {"url": "http://cdn-update-net.example:7744/is-sending", "method": "MSXML2.XMLHTTP post"}])
    (c,) = script_rats.extract(root)
    assert c["family"].startswith("Houdini / WSH RAT") and c["c2"] == ["cdn-update-net.example"]
    assert c["summary"]["C2"] == ["cdn-update-net.example:7744"] and c["_object"] == "invoice.js"
    assert [p.split(":")[0] for p in c["summary"]["Protocol"]] == ["/is-ready", "/is-sending"]


def test_a_plain_download_is_not_a_rat(tmp_path: Path) -> None:
    root = _case(tmp_path, [{"url": "http://cdn-update-net.example/is-sending", "method": "MSXML2.XMLHTTP get"},
                            {"url": "http://cdn-update-net.example/invoice.pdf", "method": "MSXML2.XMLHTTP post"}])
    assert script_rats.extract(root) == []


def test_plain_text_named_vbe_and_jse_are_read(tmp_path: Path) -> None:
    """A .vbe / .jse without a Script Encoder block is the script itself, not nothing."""
    import sys
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
    import make_samples as ms

    from docutracex.parsers import javascript
    for name, data in (("a.vbe", ms.plain_named_vbe()), ("a.jse", ms.plain_named_jse())):
        p = tmp_path / name
        p.write_bytes(data)
        dec = javascript.decode_encoded(p)
        assert dec["plain"] and "cdn-update.example.net" in dec["code"] and dec["blocks"] == 0
