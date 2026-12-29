"""Decompiler ↔ own class reader comparison: what is a real gap and what is only how the decompiler writes source."""

from __future__ import annotations

from docutracex.parsers import class_disasm


def test_source_items_without_writing_artefacts() -> None:
    src = ('@Structure.FieldOrder({"a"})\nclass X { void f() { WinDef.DWORDByReference r = new WinDef.DWORDByReference();'
           ' Object o = new java.util.HashMap<String, String>(); String s = new StringBuilder().append("q").toString();'
           ' Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() { }); o.getClass(); } }')
    calls, strings = class_disasm.source_items(src)
    assert "call FieldOrder" not in calls and "call DWORDByReference" not in calls       # annotation, inner-class ctor
    assert {"new DWORDByReference", "new HashMap", "new UncaughtExceptionHandler", "call getClass"} <= calls
    assert "new StringBuilder" not in calls and "string q" in strings


def test_anonymous_classes_have_no_name_on_the_own_side() -> None:
    calls, _ = class_disasm.own_items({"calls": [{"call": "a.b.Outer$1.<init>"}, {"call": "java.util.HashMap.<init>"}]})
    assert calls == {"new HashMap"}


def test_inner_constructor_declarations_are_not_calls() -> None:
    src = ("class Outer {\n  public Outer.Wrapper(Loop l, Object o) {\n    super();\n  }\n"
           "  Outer.Manager(Fm f) throws IOException {\n    super(f);\n  }\n  void g() { this.loop.run(); }\n}")
    calls, _ = class_disasm.source_items(src)
    assert "call Wrapper" not in calls and "call Manager" not in calls and "call run" in calls
