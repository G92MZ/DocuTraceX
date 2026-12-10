"""Performance guards for the obfuscator.io unpacker."""

from __future__ import annotations

import time

from docutracex.parsers import js_obfio


def test_control_flow_regex_is_linear_on_long_words() -> None:
    """A long run of word characters (a base64 / hex payload in a string) must not make the
    control-flow pattern backtrack per position: it took minutes on a 2 MB dropper."""
    code = "var fctPayload = '" + "QUJD" * 50_000 + "';\nvar x = 1;\n"
    t = time.perf_counter()
    assert js_obfio.t_control_flow(code + "switch(x){}") == (code + "switch(x){}", 0)
    assert js_obfio._CFF.search(code) is None
    assert time.perf_counter() - t < 2.0


def test_control_flow_still_unflattened() -> None:
    code = ("var _0xa='1|0|2'.split('|'),_0xb=0x0;while(!![]){switch(_0xa[_0xb++]){"
            "case'0':b();continue;case'1':a();continue;case'2':c();continue;}break;}")
    out, n = js_obfio.t_control_flow(code)
    assert n == 1 and out.index("a()") < out.index("b()") < out.index("c()")
