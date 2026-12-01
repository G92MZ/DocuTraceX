"""A long JS decoder loop that pushes numbers into an array is not an anti-emulation busy loop."""

from __future__ import annotations

from docutracex.resolve import js_eval

DECODER = """
var src = ""; for (var i = 0; i < 90000; i++) src += String.fromCharCode(65 + (i % 26));
function dec(s) {
    var out = []; var v = 0; var n = 0;
    for (var i = 0; i < s.length; i++) {
        v = v * 31 + s.charCodeAt(i); n++;
        if (n === 3) { out.push(v % 256, Math.floor(v / 256) % 256); v = 0; n = 0; }
    }
    return out;
}
var r = dec(src);
eval("/*LEN " + r.length + "*/");
"""

BUSY = """
var k = 0; for (var i = 0; i < 50000000; i++) { k = (k * 7 + i) % 1000003; }
eval("/*K " + k + "*/");
"""


def test_decoder_loop_runs_to_the_end() -> None:
    s = js_eval.resolve(DECODER)
    assert any("/*LEN 60000*/" in str(x.data) for x in s.stages), (s.stats, [str(u)[:120] for u in s.unresolved])


def test_numeric_busy_loop_is_still_cut() -> None:
    s = js_eval.resolve(BUSY)
    assert any("busy loop" in str(u) for u in s.unresolved)


def test_b85_decoder_sample_writes_the_whole_payload() -> None:
    import base64
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).parent))
    from test_js_techniques import _ms
    s = js_eval.resolve(_ms().js_b85_decoder_js().decode())
    (st,) = [x for x in s.stages if "CreateTextFile" in x.sink]
    data = st.data if isinstance(st.data, (bytes, bytearray)) else str(st.data).encode()
    assert base64.b64decode(data) == _ms().xworm_named_exe() + bytes(60000)
