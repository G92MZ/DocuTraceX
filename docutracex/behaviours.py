"""What each finding says that the file does, so the Findings tab can open with a few lines and not with a hundred.

One action of a file is often found by several rules: a macro that downloads and runs a program is in olevba, mraptor, our own
rules and the evaluated code. Here each finding goes to one **behaviour**: by its rule, or else by the ATT&CK technique it names.
Nothing is hidden, joined or re-rated, and it is worked out when a case is read, so cases analysed before have it too.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from functools import lru_cache
from typing import Any

from . import attackview

# id, title: in the order in which an attack happens, which is how the ones with the same severity are listed
BEHAVIOURS: tuple[tuple[str, str], ...] = (
    ("manual", "Added by the analyst"),
    ("verdict", "The verdict on the e-mail"),
    ("known", "Known malware or tool"),
    ("sender", "The sender is not who it says"),
    ("lure", "Pushes the reader to do something"),
    ("phish", "Takes the reader to a web page or asks for passwords"),
    ("disguise", "Pretends to be something else"),
    ("exploit", "Attacks the program that opens it, or loads something when opened"),
    ("carry", "Carries another file or more code inside"),
    ("run", "Downloads or runs programs or commands"),
    ("inject", "Runs code in memory or through another program"),
    ("admin", "Asks for administrator rights"),
    ("persist", "Changes the computer to stay on it"),
    ("evade", "Avoids antivirus, analysts or logs"),
    ("steal", "Takes passwords or data"),
    ("damage", "Damages or abuses the computer"),
    ("remote", "Talks to other computers or lets them in"),
    ("recon", "Asks about the computer, the user or the network"),
    ("hide", "Hides its code or its text"),
    ("odd", "Is built in an unusual way"),
    ("locked", "Could not be read whole"),
    ("other", "Other signs"),
    ("about", "What the file is"),
)
TITLES = dict(BEHAVIOURS)
_ORDER = {b: n for n, (b, _t) in enumerate(BEHAVIOURS)}
_SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}

# by the source: the ones that say one thing only
_SOURCES = {"manual": "manual", "yara": "known", "ml": "known", "c2": "known", "rmm": "remote", "stego": "carry", "donut": "carry", "renpy": "carry", "polyglot": "disguise",
            "domainsim": "disguise", "content": "disguise", "debloat": "hide", "qr": "phish"}

# by the rule (the first that fits): the ones that name no technique, or whose technique says something wider than the rule
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple((b, re.compile(rx)) for b, rx in (
    ("verdict", r"email_verdict"),
    ("sender", r"(?:spf|dkim|dmarc|arc)_\w+|from_\w+|replyto_\w+|sender_\w+|messageid_\w+|brand_display\w+|executive_\w+|freemail_\w+|"
               r"fake_reply\w*|thread_\w+|ms_(?!spam)\w+|date_header\w*|mass_mailer\w*"),
    ("lure", r"bec_\w+|callback_\w+|\w*(?:click|file|consent)fix|\w+_applescript_link|\w+_copied_command|enable_content_lure|refund_lure|phishing_wording\w*|recipient_in_\w+|password_in_body|"
             r"password_protected_attachment|mailto_freemail\w*|ms_spam\w*|calendar_\w+"),
    ("phish", r"html_(?:credential|payment|exfil|form|typed|victim|identity|auto_submit|js_redirect|hidden_iframe|dangerous_uri)\w*|link_\w+|url_display\w*|"
              r"credential_lure|device_code\w*|qr_\w+|tracking_pixel|phishing_lure_layout|pdf_(?:click_lure|page_is_a_link|ip_link|opens_link|program_link)|"
              r"form_submits\w*|submit_form|js_redirect|pdf_js_launch_url|uri|acroform"),
    ("disguise", r"dangerous_attachment|lookalike_domain|\w*double_extension|disguised_\w+|rtf_disguised\w*|polyglot\w*|pe_masquerade|msi_decoy\w*|\w*fake_header|rdp_remote_app|"
                 r"embedded_interpreter\w*|macos_app_(?:hidden|script)\w*|vscode_theme\w*|npm_command_hijack"),
    ("exploit", r"equation_editor|ole2link|\w*remote_template|remote_field\w*|objupdate\w*|package_object|alt_chunk|office_unc\w*|\w*unc_(?:link|icon)\w*|"
                r"library_remote\w*|pdf_known_cve|pdf_js_exploit\w*|webservice|external_relationship|oleid_ext_rels|js_heap_spray|vsto_addin|"
                r"embedded_ole_object|oleid_objectpool|include_picture"),
    ("carry", r"embedded_(?:pe|ole|file|program)\w*|html_(?:smuggling|loader)\w*|js_blob|\w+_resolved_stages|\w*embedded_(?:file|binary|cab|pe)|payload_\w+|"
              r"\w*overlay\w*|data_after_eof|ole_trailing\w*|lnk_appended\w*|pe_encrypted_resource|dotnet:(?:resource|bitmap|packed)\w*|pe:resource\w*|"
              r"html_attachment|macro_capable\w*|svg_active\w*|py_exec_layers|pe_unpacked|pe_decrypted\w*|ahk_script|autoit_a3x|pyinstaller\w*|document_variables"),
    ("run", r"vba_macros\w*|vba_deobf_\w+|olevba_(?:autoexec|suspicious|ioc)|mraptor\w*|oleid_(?:vba|xlm)|xlm_(?!anti|self)\w+|dde\w*|\w+_resolved_(?:download|launch|exec)|"
            r"script_(?:attack_chain|exec|eval|download|dll_load|admin_shell)|bat_joins\w*|\w+_dynamic_call|launch\w*|open_action|additional_actions|auto_javascript|"
            r"js|javascript|javascript_extracted|active_content\w*|update_adds\w*|html_script|html_dynamic\w*|pe_exec_imports|dotnet:downloads\w*|ps_hidden|"
            r"py_hidden_window|py_suspicious_imports|lnk_hidden_window|msi_(?!dll|decoy|not_)\w+|devpkg\w*|npm_\w+|pypi_\w+|repo_(?:runs|ai_hook|ai_inst|git|build|container)\w*|vscode_\w+|browser_remote\w*|ppt_program\w*|"
            r"wsh_wmi|java_agent|sfx_runs"),
    ("inject", r"\w*shellcode\w*|script_process_injection|\w*dll_side\w*|lief_forwarded\w*|go:memory\w*|dotnet:(?:assembly_load|pinvoke|decrypts)\w*|"
               r"pe_(?:memory_imports|inject|section_wx|memory_only|tls)\w*|java_defineclass|py_ctypes|ps_layered\w*|ps_dynamic_api|pe_dynamic_resolve"),
    ("evade", r"repo_rewrites_history|repo_code_out_of_sight|\w*anti(?:_analysis|vm)|script_(?:amsi|av)\w*|js_devtools|hidden_text|pe_signature_lost|browser_removes\w*|encrypted_default\w*"),
    ("steal", r"repo_workflow_secrets|repo_ai_traffic|script_(?:keychain|password)\w*|browser_wide\w*|cmd_messenger_api|pe_spy\w*"),
    ("remote", r"rmm\w*|sh_reverse_shell|rdp_shares\w*|native_rust_crates\w*|pe_rust_crates\w*|js_web_request"),
    ("persist", r"macos_launch\w*|browser_\w+"),
    ("hide", r"\w*obfusc\w*|\w*deobf\w*|\w*decoy_code|js_(?:arith|escape|fromchar|iife|xor|payload|unescape|atob|eval|function)\w*|objdata\w*|hidden_sheets?|"
             r"xlm_self\w*|olevba_\w+string|object_stream|dotnet:\w+|go:(?:garble|random)\w*|pe_(?:packed|packer|protector|code|few|no_imports|nonsense|bloated)\w*|"
             r"native_\w*not_unpacked|script_(?:decode|strings)\w*|lnk_(?:padded|truncated)\w*|vba_stomping|html_entity\w*|java_(?:base64|crypto)"),
    ("odd", r"pe_(?:malformed|entrypoint|odd|timestamp)\w*|lief_(?:checksum|macho_unsigned)\w*|malformed_xml|incremental_update|go:metadata\w*|author_local\w*|"
            r"pe_pdb_words|lief_pdb\w*"),
    ("locked", r"encrypted_archive|\w+_not_extracted|pe_unpack_failed|authenticode_check\w*|password_in_email"),
))

# by the technique, for all the others
_TECHNIQUES: dict[str, str] = {t: b for b, ts in {
    "phish": "T1566 T1598", "disguise": "T1036", "exploit": "T1203 T1187 T1221 T1068 T1190",
    "run": "T1059 T1105 T1106 T1204 T1218 T1047 T1129 T1569 T1216 T1127 T1202 T1195 T1072 T1559", "inject": "T1055 T1620 T1574 T1014",
    "admin": "T1548 T1134", "persist": "T1053 T1037 T1098 T1112 T1136 T1137 T1176 T1197 T1505 T1543 T1546 T1547 T1554 T1542",
    "evade": "T1070 T1202 T1222 T1480 T1497 T1553 T1564 T1622 T1685 T1686 T1211 T1207",
    "steal": "T1003 T1005 T1020 T1025 T1030 T1039 T1040 T1041 T1048 T1056 T1074 T1110 T1111 T1113 T1114 T1115 T1119 T1123 T1125 T1185 T1212 "
             "T1213 T1528 T1539 T1550 T1552 T1555 T1557 T1558 T1560 T1567 T1606 T1649 T1657",
    "damage": "T1485 T1486 T1489 T1490 T1491 T1495 T1496 T1498 T1499 T1529 T1531 T1561 T1565",
    "remote": "T1008 T1021 T1071 T1090 T1092 T1095 T1102 T1104 T1132 T1205 T1210 T1219 T1563 T1568 T1570 T1571 T1572 T1573",
    "recon": "T1007 T1010 T1012 T1016 T1018 T1033 T1046 T1049 T1057 T1069 T1082 T1083 T1087 T1120 T1124 T1135 T1201 T1217 T1482 T1518 T1580 T1614 T1615",
    "hide": "T1027 T1140 T1001", "about": "T1587 T1588",
}.items() for t in ts.split()}

# by the tactic (its place in attack_techniques.json), for the techniques that are not above: first the ones that say most
_TACTICS = ((14, "damage"), (8, "steal"), (13, "steal"), (11, "steal"), (12, "remote"), (10, "remote"), (7, "evade"), (6, "evade"),
            (4, "persist"), (5, "admin"), (3, "run"), (2, "run"), (9, "recon"), (0, "recon"), (1, "about"))


def _by_technique(technique: str) -> str:
    main = technique.split(".")[0]
    if main in _TECHNIQUES:
        return _TECHNIQUES[main]
    row = attackview.table()["techniques"].get(main)
    return next((b for n, b in _TACTICS if row and n in row[1]), "")


@lru_cache(maxsize=4096)
def _by_rule(source: str, rule: str) -> str:
    if source in _SOURCES:
        return _SOURCES[source]
    name = rule.lower()
    return next((b for b, rx in _RULES if rx.fullmatch(name)), "")


def of(finding: dict[str, Any]) -> str:
    """The id of its behaviour."""
    source, rule = str(finding.get("source") or ""), str(finding.get("rule") or "")
    if source != "manual" and finding.get("severity") == "info":
        return "about"                                         # (it says what there is, not that it is bad)
    if found := _by_rule(source, rule):
        return found
    for t in attackview.of(finding):
        if b := _by_technique(t):
            return b
    return "other"


def add(findings: Iterable[dict[str, Any]]) -> None:
    """Writes its behaviour in each finding."""
    for f in findings:
        f["behaviour"] = of(f)


def titles(findings: Iterable[dict[str, Any]]) -> list[dict[str, str]]:
    """[{id, title}] of the behaviours there are: first the most severe, and in the order of an attack."""
    worst: dict[str, int] = {}
    for f in findings:
        b = f.get("behaviour") or of(f)
        worst[b] = min(worst.get(b, 9), 8 if f.get("silenced") else _SEV.get(str(f.get("severity")), 4))
    return [{"id": b, "title": TITLES[b]} for b in sorted(worst, key=lambda b: (worst[b], _ORDER[b]))]
