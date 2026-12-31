"""What a case adds up to: malicious, suspicious, inconclusive or no signs, with the findings that say so and what the file does.

It is worked out from the findings of the static analysis with fixed rules, no score and no AI, so every word can be traced to a
finding. Nothing is hidden: when a part could not be read, the verdict says which.

- **malicious**: the configuration of a known family was read, the analyst confirmed a serious finding, or two different findings of
  high severity agree and at least one is about what the file *does* (runs, downloads, persists…), not only about how it looks.
- **suspicious**: one finding of high severity, a family recognised without its settings, or several of medium severity about
  different things.
- **inconclusive**: nothing of that, and part of the file could not be read.
- **none**: nothing of that. It is not a certificate that the file is clean.

False positives and what the analyst marked as informational do not count, and YARA hits count once marked."""

from __future__ import annotations

import re
from typing import Any

from . import attackview

LEVELS = ("malicious", "suspicious", "inconclusive", "none")
LABEL = {"malicious": "Malicious", "suspicious": "Suspicious", "inconclusive": "Inconclusive", "none": "No signs"}
_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}

# (id, what the step is called, how it is said in the summary, rules that belong to it, ATT&CK techniques or tactics). The first that fits.
_STEPS: list[tuple[str, str, str, str, tuple[str, ...]]] = [
    ("talk", "Talks to its server", "talks to its own server", r"^c2:|exfil", ("T1071", "T1095", "T1571", "T1572", "T1573", "T1090", "T1102", "T1132", "T1568", "T1041", "T1567")),
    ("carry", "Carries another program inside", "carries another program inside",
     r"stego|payload|embedded_(?:pe|exe|file)|resource_decrypted|_carrier|smuggl|dll_sideloading|binary_in|pe_in_|appended_p", ("T1027.003", "T1027.006", "T1027.009", "T1574")),
    ("fetch", "Downloads from the internet", "downloads from the internet", r"download|remote_template|external_relationship|_url_fetch|dde|remote_dependency|own_updates|remote_code", ("T1105", "T1221")),
    ("inject", "Runs code in memory", "runs code in memory", r"inject|shellcode|assembly_load|hollow|amsi|decrypts_and_runs|memory_loader", ("T1055", "T1620")),
    ("persist", "Stays on the computer", "stays on the computer", r"persist|run_key|schtask|startup|autostart|service_install", ("T1547", "T1053", "T1543", "T1546", "T1037", "T1136", "T1505")),
    ("steal", "Collects data or credentials", "collects data or credentials", r"credential|wide_access|password_prompt|keychain|login_form|payment_form|keylog|stealer|html_exfil|harvest|clipboard",
     ("Credential Access", "Collection", "T1598")),
    ("damage", "Damages the system", "damages the system", r"ransom|shadow|wipe|vssadmin|kill_services", ("Impact",)),
    ("lure", "Pretends to be something else", "pretends to be something else",
     r"lookalike|brand|masquerad|double_ext|spoof|email_verdict|clickfix|filefix|consentfix|applescript_link|copied_command|bitb|phish|lure|victim_prefilled|device_code|homoglyph|rtlo|signature_invalid",
     ("Initial Access", "Reconnaissance", "Resource Development", "T1036", "T1553")),
    ("look", "Looks around the computer", "looks around the computer", r"discovery|enum", ("Discovery",)),
    ("hide", "Hides what it does", "hides what it does", r"obfus|encoded|packed|protector|reactor|garble|hidden|tls_callback|entrypoint|hex_|nonsense|random_names|signature_lost", ("Stealth", "Defense Impairment", "T1027")),
    ("run", "Runs commands or code", "runs commands or code", r"exec|_iex|lolbin|shell|activex|wmi|attack_chain|autoexec|macro|custom_action|mraptor", ("Execution",)),
    ("other", "Other findings", "", r"", ()),
]
_ORDER = ["lure", "run", "hide", "carry", "fetch", "inject", "persist", "look", "steal", "talk", "damage", "other"]      # the order in which it is told
_ACTS = {"run", "carry", "fetch", "inject", "persist", "steal", "talk", "damage"}
_TITLE = {s[0]: s[1] for s in _STEPS}
_SAID = {s[0]: s[2] for s in _STEPS}

# Facts about the reading, not about the file's behaviour: they neither add to the verdict nor appear as steps.
_CONTEXT = re.compile(r"_deobfuscated$|_unresolved_dynamic_call$|_code_not_followed$|_resolved_stages$|strings_decrypted$|strings_emulated$|^not_a_zip$|^oleid_|^pe_malformed$|_unpacked$")
# A part that was not read
_UNREAD = re.compile(r"^encrypted_(?:archive|document|file|pdf)|overlay_encrypted|pe_protector|pe_code_obfuscated|^go:garble|elf_packed|^c2:dynamic_analysis|pe_no_imports|^pe_packed$")
_NOT_OPENED = re.compile(r"not opened|could not be (?:opened|read|decrypted)|password protected", re.I)


def step_of(f: dict[str, Any]) -> str:
    """The step of the story that a finding belongs to."""
    rule = str(f.get("rule") or "").lower()
    if rule == "c2:dynamic_analysis":                 # a loader whose payload could not be opened
        return "carry"
    techniques = attackview.of(f)
    data = attackview.table()
    tactics = {data["tactics"][n][2] for t in techniques for n in (data["techniques"].get(t) or ["", []])[1]}
    for sid, _title, _said, pattern, marks in _STEPS:
        if pattern and re.search(pattern, rule):
            return sid
        if any(t == m or t.startswith(m + ".") for m in marks for t in techniques):
            return sid
    for sid, _title, _said, _pattern, marks in _STEPS:
        if tactics & set(marks):
            return sid
    return "other"


def plain(detail: str) -> str:
    """The text of a finding without the file it came from and the technique numbers, which are shown apart."""
    s = re.sub(r"^(?:\s*\[[^\]]{1,300}\])+\s*", "", detail)
    s = re.sub(r"\s*(?:·\s*)?\(?\bT1\d{3}(?:\.\d{3})?(?:\s*,\s*T1\d{3}(?:\.\d{3})?)*\)?", "", s)
    s = re.sub(r"\s{2,}", " ", s).strip(" ·")
    return s[:1].upper() + s[1:320] if s else detail[:320]


def _proof(f: dict[str, Any]) -> dict[str, Any]:
    return {"id": str(f.get("id") or ""), "severity": str(f.get("severity")), "source": str(f.get("source") or ""), "rule": str(f.get("rule") or ""),
            "text": plain(str(f.get("detail") or "")), "location": str(f.get("location") or "")[:200], "step": step_of(f),
            "confirmed": (f.get("mark") or {}).get("state") == "true_positive"}


def _downloads(modules: dict[str, Any]) -> list[dict[str, str]]:
    """The addresses that the scripts of the case fetch, and what for."""
    out: dict[str, dict[str, str]] = {}
    for m in modules.values():
        scripts = m.get("scripts") if isinstance(m, dict) else None
        for s in scripts if isinstance(scripts, list) else []:
            res = s.get("resolution") if isinstance(s, dict) else None
            for d in (res or {}).get("downloads") or []:
                if d.get("url") and d.get("resolved", True):
                    out.setdefault(str(d["url"]), {"url": str(d["url"])[:300], "use": str(d.get("use") or "")[:160]})
    return list(out.values())


def _families(modules: dict[str, Any], dropped: set[str]) -> list[dict[str, Any]]:
    """The malware families the C2 module names: with its settings read, or only recognised."""
    out: dict[str, dict[str, Any]] = {}
    for c in (modules.get("c2") or {}).get("configs") or []:
        if c.get("finding_id") in dropped or not c.get("family") or c.get("kind") == "dynamic_analysis":
            continue
        s = c.get("summary") or {}
        servers = [str(x) for x in (s.get("C2") or s.get("Hosts") or c.get("c2") or []) if x] if isinstance(s, dict) else []
        e = out.setdefault(str(c["family"]), {"name": str(c["family"]), "servers": [], "read": False})
        e["servers"] += [x for x in servers if x not in e["servers"]]
        e["read"] = e["read"] or bool(servers)
    return list(out.values())


def build(findings: list[dict[str, Any]], modules: dict[str, Any] | None = None, steps_run: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """``{level, label, summary, why, proofs, steps, unread, families, counts}`` from the marked findings of a case."""
    modules = modules or {}
    findings = [f for f in findings if not f.get("silenced")]
    dropped = {str(f.get("id")) for f in findings if (f.get("mark") or {}).get("state") in ("false_positive", "informational")}
    kept = [f for f in findings if str(f.get("id")) not in dropped and f.get("severity") in ("high", "medium")
            and ((f.get("mark") or {}).get("state") == "true_positive" or not _CONTEXT.search(str(f.get("rule") or "")))]
    best: dict[str, dict[str, Any]] = {}                                    # one proof per rule: the same thing seen twice is one thing
    times: dict[str, int] = {}
    for f in sorted(kept, key=lambda f: ((f.get("mark") or {}).get("state") != "true_positive", _RANK[f["severity"]], len(str(f.get("detail") or "")) > 260)):
        rule = str(f.get("rule") or "")
        times[rule] = times.get(rule, 0) + 1
        best.setdefault(rule, _proof(f))
    proofs = [{**p, "times": times[r]} for r, p in best.items()]
    families = _families(modules, dropped)
    named = {r for r in best if r.startswith("c2:") and r != "c2:dynamic_analysis"}
    mail = ((modules.get("mailrules") or {}).get("verdict") or {}).get("verdict")

    read = [p for p in proofs if p["severity"] == "high" and (p["rule"] in named or p["rule"] == "reputation:file")]
    confirmed = [p for p in proofs if p["confirmed"] and p["severity"] == "high"]
    strong = [p for p in proofs if p["severity"] == "high" or p["rule"] in named or p["rule"] == "c2:dynamic_analysis"]
    acts = [p for p in strong if p["step"] in _ACTS]
    medium = [p for p in proofs if p["severity"] == "medium" and p not in strong]
    package = bool(modules.get("devpkg"))
    if package:                               # hundreds of files, each for a thing: two findings agree when they are about the same one
        strong, medium = _same_file(kept, strong), _same_file(kept, medium)
        acts = [p for p in strong if p["step"] in _ACTS]

    if read:
        level = "malicious"
        why = ("The configuration of a known malware family is in it." if any(f["read"] for f in families) else
               "A known malware family was recognised in it." if any(p["rule"] in named for p in read) else "The reputation services know this file as malicious.")
    elif confirmed:
        level, why = "malicious", "You confirmed a finding of high severity."
    elif mail == "malicious":
        level, why = "malicious", "The message adds up to malicious with the e-mail rules, payload included."
    elif len(strong) >= 2 and acts:
        level, why = "malicious", f"{len(strong)} serious findings of different kinds agree{' about the same file' if package else ''}."
    elif strong:
        level, why = "suspicious", ("One serious finding, with nothing else of that weight to back it." if len(strong) == 1
                                    else "Serious findings, but all about how it looks and none about what it does.")
    elif mail in ("phishing", "suspicious"):
        level, why = "suspicious", f"The e-mail rules find the message {'to be phishing' if mail == 'phishing' else 'suspicious'}."
    elif len(medium) >= 3 and len({p["step"] for p in medium}) >= 2:
        level, why = "suspicious", f"{len(medium)} findings of medium severity about different things. Installers and administration scripts can do this too."
    else:
        level, why = "none", "Nothing found says that it is malicious."

    unread = _unread(findings, dropped, steps_run or [])
    if level == "none" and unread:
        level, why = "inconclusive", "Nothing found says that it is malicious, but part of it could not be read."
    elif level == "none" and mail == "inconclusive":
        points = ((modules.get("mailrules") or {}).get("verdict") or {}).get("doubts") or []
        level, why = "inconclusive", "Nothing found says that it is malicious, but the message cannot be taken as good: " + "; ".join(points[:3]) + "."

    weight = {id(p): (p not in confirmed, p not in read, _RANK[p["severity"]], p["step"] not in _ACTS) for p in proofs}
    ranked = sorted(proofs, key=lambda p: weight[id(p)])
    shown: list[dict[str, Any]] = []
    for p in ranked:                                                        # one of each kind first, so that five proofs are not five times the same
        if len(shown) < 5 and p["step"] not in {q["step"] for q in shown}:
            shown.append(p)
    shown += [p for p in ranked if p not in shown and p["severity"] == "high"][:max(0, 5 - len(shown))]
    shown.sort(key=lambda p: weight[id(p)])
    if level in ("none", "inconclusive"):
        shown = shown[:3]

    story = _story(ranked, _downloads(modules), families)
    return {"level": level, "label": LABEL[level], "why": why, "summary": _sentence(level, story, families, unread, mail == "inconclusive" and not unread), "proofs": shown, "steps": story, "unread": unread,
            "families": families, "counts": {"high": sum(p["severity"] == "high" for p in proofs), "medium": sum(p["severity"] == "medium" for p in proofs)}}


def _same_file(kept: list[dict[str, Any]], proofs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The proofs of the file that has most of them. What the manifest of a package says goes with every file."""
    rules = {p["rule"] for p in proofs}
    at: dict[str, set[str]] = {}
    for f in kept:
        if f.get("rule") in rules:
            at.setdefault("" if f.get("source") == "devpkg" else str(f.get("location") or ""), set()).add(str(f["rule"]))
    whole = at.pop("", set())
    best = max(at.values(), key=len, default=set()) | whole
    return [p for p in proofs if p["rule"] in best]


def _unread(findings: list[dict[str, Any]], dropped: set[str], steps_run: list[dict[str, Any]]) -> list[str]:
    out = []
    for f in findings:
        rule, detail = str(f.get("rule") or ""), str(f.get("detail") or "")
        if str(f.get("id")) in dropped or not (_UNREAD.search(rule) or (rule.endswith("_code_not_followed") and f.get("severity") != "low") or (_NOT_OPENED.search(detail) and f.get("severity") != "info")):
            continue
        out.append(plain(detail)[:220])
    out += [f"This step failed: {s.get('step')}" for s in steps_run if s.get("status") == "error"]
    return list(dict.fromkeys(out))[:8]


def _story(ranked: list[dict[str, Any]], downloads: list[dict[str, str]], families: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """What it does, in the order it usually happens, each step with the findings behind it."""
    steps: dict[str, list[dict[str, Any]]] = {}
    for p in ranked:
        if p["rule"].startswith("c2:") and p["step"] == "talk":
            continue                                  # naming a family is not talking to a server: its servers are added below
        steps.setdefault(p["step"], []).append({k: p[k] for k in ("id", "text", "severity", "source", "times")})
    if downloads:
        rest = [x for x in steps.get("fetch", []) if not any(d["url"][:60] in x["text"] for d in downloads)]
        steps["fetch"] = [{"text": f"{d['url']} ({d['use']})" if d["use"] else d["url"], "value": d["url"]} for d in downloads[:6]] + rest
    servers = [{"text": f"{f['name']}: {s}", "value": s} for f in families for s in f["servers"][:4]]
    if servers:
        steps["talk"] = servers[:8] + [x for x in steps.get("talk", []) if not any(s["value"] in x["text"] for s in servers)]
    return [{"id": sid, "title": _TITLE[sid], "items": steps[sid][:6], "more": max(0, len(steps[sid]) - 6)} for sid in _ORDER if steps.get(sid)]


def _sentence(level: str, story: list[dict[str, Any]], families: list[dict[str, Any]], unread: list[str], message: bool = False) -> str:
    """One line for the top of the case."""
    does = [_SAID[s["id"]] for s in story if s["id"] in _SAID and _SAID[s["id"]]]
    said = ", ".join(does[:-1]) + (" and " if len(does) > 1 else "") + does[-1] if does else ""
    if level in ("malicious", "suspicious"):
        who = " and ".join(f["name"] for f in families[:3])
        if who:
            return f"Recognised as {who}. It {said}." if said else f"Recognised as {who}."
        return f"It {said}." if said else "See the findings."
    if level == "inconclusive" and message:
        return "Nothing was found against the message, and nothing proves that it is good. Check it with whoever it says it comes from, by another way."
    if level == "inconclusive":
        return "What could be read shows no signs of malware. Open it in a sandbox before trusting it."
    return "The static analysis shows no signs of malware. That is not proof that the file is clean."


def of_case(paths: Any) -> dict[str, Any]:
    """The verdict of a case as it stands now, marks included."""
    from . import marks as marks_service
    from .storage import read_json
    found = marks_service.apply(marks_service.case_findings(paths), marks_service.read_marks(paths))["findings"]
    summary = read_json(paths.summary) or {}
    ran = [m for m in summary.get("modules_run") or [] if m in _MODULES]
    return build(found, {m: read_json(paths.subresult(m)) or {} for m in ran}, summary.get("steps"))


# The results it reads besides the findings: the families, the e-mail rules and the scripts with their downloads
_MODULES = ("c2", "mailrules", "devpkg", "powershell", "vbscript", "javascript", "batch", "python", "script")


def remember(paths: Any) -> dict[str, Any]:
    """Works the verdict out again and keeps its level in the summary, for the list of cases."""
    from .storage import read_json, write_json
    v = of_case(paths)
    summary = read_json(paths.summary)
    if summary and summary.get("verdict") != v["level"]:
        write_json(paths.summary, {**summary, "verdict": v["level"]})
    return v
