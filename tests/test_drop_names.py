"""Files a script writes keep the name it gave them (and .dll when they are DLLs); names DocuTraceX makes up
are never compared with the PE's OriginalFilename (no false pe_masquerade)."""

from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from test_js_techniques import _ms  # noqa: E402

from docutracex import analyze, cases, decrypted  # noqa: E402
from docutracex.config import settings  # noqa: E402
from docutracex.parsers import pe  # noqa: E402
from docutracex.storage import CasePaths, read_json  # noqa: E402


def test_names_and_extension(tmp_path) -> None:
    sys.path.insert(0, str(Path(__file__).parents[1] / "scripts"))
    import binkit as bk
    blob = bk.pe(dll=True, gui=False, exports=["X"])
    items = decrypted.write([
        {"how": "js-drop", "origin": "o", "sha256": "ab" * 32, "data": blob, "ext": ".exe",
         "dropped_as": "C:\\Users\\u\\AppData\\Local\\Temp\\vcruntime140.dll"},
        {"how": "js-drop", "origin": "o", "sha256": "cd" * 32, "data": blob, "ext": ".exe"},
    ], tmp_path)
    assert [i["filename"] for i in items] == ["abababab_vcruntime140.dll", "decrypted_js-drop_cdcdcdcd.dll"]
    assert decrypted._dropped_name("..") == "" and decrypted._dropped_name("a/b/c.vbs") == "c.vbs"
    assert pe._tool_named("extracted/stages/decrypted_js-drop_0f0f0f0f.exe")
    assert not pe._tool_named("extracted/stages/0f0f0f0f_version.dll") and not pe._tool_named("decrypted_x.exe")


def test_js_dropped_dlls_end_to_end(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(settings, "cases_dir", tmp_path)
    m = cases.create_case(io.BytesIO(_ms().js_drop_dll_js()), "factura_2026_0187_runtime.js")
    paths = CasePaths(m["analysis_id"])
    analyze.run_analysis(paths.root)
    tree = read_json(paths.subresult("nested"))["tree"]
    found = {n["filename"].split("_", 1)[1]: n for n in tree}
    assert set(found) == {"vcruntime140.dll", "version.dll"}
    rules = {k: {f.get("rule") or f.get("id") for f in n.get("findings") or []} for k, n in found.items()}
    assert "pe_masquerade" not in rules["vcruntime140.dll"] and "pe_masquerade" in rules["version.dll"]
    assert all(n["decrypted_from"].endswith("→ DLL") for n in found.values())
