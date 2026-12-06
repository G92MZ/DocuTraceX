"""Code a script defines and never reaches (decoy functions), read from the text for the languages with their
own evaluator, and reported as <lang>_decoy_code when the script also does something."""
from __future__ import annotations

import zipfile
from pathlib import Path

import pytest

from docutracex.resolve import au3_eval, decoy, js_eval, ps_eval, report, vbs_eval

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(("lang", "code", "left"), [
    ("js", "function used(a){ return a+1 }\nfunction dead(b){ var s='}'; return b }\nused(2);\n", ["dead"]),
    ("js", "var f = function(){ return 1 };\nfunction g(){ function inner(){} return f() }\nsetTimeout('g()', 1);\n",
     []),                                              # named in a string: counted as used; nested goes with g
    ("vbs", "Function Used(a)\n Used = a\nEnd Function\nSub Dead()\n x = 1\nEnd Sub\nWScript.Echo used(1)\n",
     ["Dead"]),
    ("ps", "function Get-A { param($x) $x }\nfunction Get-Dead { '#}' }\nGet-A 1\n", ["Get-Dead"]),
    ("au3", "Func A($x)\n Return B($x)\nEndFunc\nFunc B($y)\n Return $y\nEndFunc\nFunc C()\nEndFunc\nA(1)\n", ["C"]),
    ("py", "def a():\n    return b()\n\ndef b():\n    return 1\n\ndef dead():\n    pass\n\na()\n", ["dead"]),
])
def test_static_reachability(lang: str, code: str, left: list[str]) -> None:
    got = decoy.static(code, lang)
    if not left:
        assert got is None
        return
    assert got and got["functions"] == len(left)
    names = {d[0] for d in decoy.definitions(code, lang)}
    assert set(left) <= names


@pytest.mark.parametrize(("name", "fn", "lang"), [
    ("javascript/sample_decoy_filler.js", js_eval.resolve, "js"),
    ("vbscript/sample_decoy_filler.vbs", vbs_eval.resolve, "vbs"),
    ("powershell/sample_decoy_filler.ps1", ps_eval.resolve, "ps"),
    ("other-scripts/sample_decoy_filler.au3", au3_eval.resolve, "au3"),
])
def test_samples(name: str, fn, lang: str) -> None:
    with zipfile.ZipFile(ROOT / "samples" / "samples.zip") as z:
        code = z.read(name, pwd=b"infected").decode()
    r = report.run(fn, code, "t", lang)
    rules = {f["rule"]: f for f in r["findings"]}
    hit = next(v for k, v in rules.items() if k.endswith("_decoy_code"))
    assert "80 function(s)" in hit["detail"] and any(k.endswith("_resolved_download") for k in rules)


def test_nothing_done_no_verdict() -> None:
    code = "\n".join(f"function f{i}(a){{ var s = 'x'.repeat({i}); return s + a + {'1' * 200} }}" for i in range(200))
    assert decoy.static(code, "js")["share"] > 0.9
    r = report.run(js_eval.resolve, code, "t", "js")
    assert not any(f["rule"].endswith("_decoy_code") for f in r["findings"])
