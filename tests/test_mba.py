"""MBA / opaque-expression simplification of pseudocode (binprotect, OLLVM substitution, Tigress)."""

from __future__ import annotations

import random

from docutracex.codeanalysis import mba


def s(e: str) -> str | None:
    return mba.simplify_expr(e, random.Random(7))


def test_linear_mba_identities_fold_to_one_operation() -> None:
    assert s("(v3 & ~v8) - (~v3 & v8)") == "v3 - v8"
    assert s("(v3 ^ v9) + (v3 & v9) * 2") == "v3 + v9"
    assert s("(a0 | 0x2497bca5) - (a0 & 0x2497bca5)") == "a0 ^ 0x2497bca5"
    assert s("(v8 & ~v13) * 2 - (v8 ^ v13)") == "v8 - v13"
    assert s("(v10 ^ v3) + (~v10 & v3) * -2") == "v10 - v3"
    assert s("(~v5 | 0xffffffffe2352d3c) - ~v5") == "v5 & -0x1dcad2c4"
    assert s("((long long)p->x ^ q[2]) + ((long long)p->x & q[2]) * 2") == "p->x + q[2]"
    assert s("((unsigned long long)&v2 | 0x1dcb8ecd) - ((unsigned long long)&v2 & 0x1dcb8ecd)") == \
        "(unsigned long long)&v2 ^ 0x1dcb8ecd"


def test_opaque_values_become_their_constant() -> None:
    assert s("a0 * (a0 + 1) & 1") == "0"
    assert s("(x | 1) & 1") == "1"


def test_what_is_not_sure_or_not_shorter_is_left_alone() -> None:
    assert s("v1 + v2") is None                                  # nothing to do
    assert s("(x + 1) & 0xff") is None                           # no shorter equivalent
    assert s("(unsigned int)v1 ^ v2 + 3") is None                # a narrowing cast
    assert s("(a >> 3) ^ b + c") is None                         # shifts are not handled
    assert s("(a & ~b) - (~a & b) == 0") is None                 # comparisons are not
    assert s("(a ^ b) + (c & d) * 2 + (e | f)") is None          # more atoms than it handles


def test_lines_of_pseudocode() -> None:
    code = ("long long f(unsigned long long a0,unsigned long long a1)\n{\n  v4 = (v7 | 0x74f7) - (v7 & 0x74f7);\n"
            "  sub_1(((a0 ^ a1) + (a0 & a1) * 2), 3);\n  return (~a1 & a0) - (~a0 & a1);\n}")
    out, n = mba.simplify_code(code)
    assert n == 3
    assert "v4 = v7 ^ 0x74f7;" in out and "sub_1(a0 + a1, 3);" in out and "return a0 - a1;" in out
    assert mba.simplify_code("int f(void)\n{\n  return 1;\n}") == ("int f(void)\n{\n  return 1;\n}", 0)


def test_string_literals_are_never_touched() -> None:
    line = '    f(a0,sqlite3_mprintf("UPDATE \'%q\' SET pgno=(pgno & ~1) WHERE x",v2));'
    assert mba.simplify_code(line) == (line, 0)
    line2 = '  g("(a & ~b) - (~a & b)", (a0 & ~a1) - (~a0 & a1));'
    out, n = mba.simplify_code(line2)
    assert n == 1 and out == '  g("(a & ~b) - (~a & b)", a0 - a1);'


def test_the_sample_reads_simplified(tmp_path) -> None:  # noqa: ANN001
    import json

    import pytest

    import make_samples as ms
    from docutracex import codeanalysis as ca
    if not ca.available():
        pytest.skip("Rizin not provisioned")
    (tmp_path / "m.exe").write_bytes(ms.mba_expressions_exe())
    ca.analyze(tmp_path / "m.exe", mode="native", names=None, out_file=tmp_path / "o.json", lock_path=tmp_path / "l")
    code = "\n".join(v.get("code") or "" for v in json.loads((tmp_path / "o.json").read_text())["decompiled"].values())
    assert "return a0 - a1;" in code and "return a0 + a1;" in code and "return 0;" in code
