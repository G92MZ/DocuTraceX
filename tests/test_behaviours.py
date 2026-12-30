"""Findings by what they say the file does (docutracex/behaviours.py)."""

from __future__ import annotations

import pytest

from docutracex import attackview, behaviours
from docutracex.parsers import command_rules, script_rules


def _f(source: str, rule: str, severity: str = "high", detail: str = "") -> dict:
    return {"source": source, "rule": rule, "severity": severity, "detail": detail}


@pytest.mark.parametrize("source, rule, want", [
    ("email", "email_verdict", "verdict"), ("email", "spf_fail", "sender"), ("mailrules", "bec_bank_details_change", "lure"), ("mailrules", "lookalike_domain", "disguise"),
    ("html", "html_credential_form", "phish"), ("qr", "qr_code_url", "phish"), ("shortcut", "shortcut_double_extension", "disguise"),
    ("rtf", "equation_editor", "exploit"), ("officerules", "remote_template", "exploit"), ("html", "html_smuggling", "carry"),
    ("stego", "stego:payload", "carry"), ("olevba", "olevba_autoexec", "run"), ("mraptor", "mraptor_suspicious", "run"),
    ("vbscript", "vba_resolved_download", "run"), ("ooxml", "dde_auto", "run"), ("pe", "pe_inject_imports", "inject"),
    ("msi", "msi_dll_sideloading", "inject"), ("macplist", "macos_launch_persistence", "persist"), ("script", "script_amsi_etw_patch", "evade"),
    ("script", "script_password_prompt", "steal"), ("script", "sh_reverse_shell", "remote"), ("pe", "pe_packed", "hide"),
    ("dotnet", "dotnet:obfuscator", "hide"), ("pe", "pe_malformed", "odd"), ("unlock", "encrypted_archive", "locked"),
    ("unlock", "msi_not_extracted", "locked"), ("yara", "Any_Rule", "known"), ("manual", "manual:ioc", "manual"), ("new", "never_seen", "other"),
])
def test_by_the_rule(source: str, rule: str, want: str) -> None:
    assert behaviours.of(_f(source, rule)) == want


def test_by_the_technique_when_the_rule_says_nothing() -> None:
    assert behaviours.of(_f("new", "new_rule", detail="keeps itself in the registry · T1547.001")) == "persist"
    assert behaviours.of(_f("new", "new_rule", detail="encrypts the files (T1486)")) == "damage"
    assert behaviours.of(_f("new", "new_rule", detail="starts in Safe Mode · T1688")) == "evade"           # by its tactic
    assert [t[1] for t in attackview.table()["tactics"]][8] == "credential-access" and len(attackview.table()["tactics"]) == 15
    assert behaviours.of(_f("pe", "pe_image", "info", "PE EXE (x86) · T1204.002")) == "about"      # (it only says what it is)


def test_no_rule_of_the_tables_is_left_out() -> None:
    lost = [r[0] for r in script_rules._RULES if behaviours.of(_f("script", r[0], r[2], f"{r[5]} · {r[3]}")) == "other"]
    lost += [r[0] for r in command_rules.RULES if behaviours.of(_f("batch", r[0], r[1], f"{r[4]} · {r[2]}")) == "other"]
    assert not lost


def test_the_order_and_what_is_silenced() -> None:
    fs = [_f("pe", "pe_image", "info"), _f("pe", "pe_packed", "medium"), _f("olevba", "olevba_autoexec", "medium"), _f("email", "spf_fail"),
          {**_f("pe", "pe_inject_imports"), "silenced": {"why": "signed"}}]
    behaviours.add(fs)
    # the most severe first and, with the same severity, as an attack goes; what is silenced does not lead
    assert [t["id"] for t in behaviours.titles(fs)] == ["sender", "run", "hide", "about", "inject"]
    assert len({t for _b, t in behaviours.BEHAVIOURS}) == len(behaviours.BEHAVIOURS)
    assert {b for b, _rx in behaviours._RULES} | set(behaviours._TECHNIQUES.values()) | set(behaviours._SOURCES.values()) <= set(behaviours.TITLES)
