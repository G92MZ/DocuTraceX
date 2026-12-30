"""What happened here: the story of a case in a few lines, and what could not be seen.

Built when a case is read, from what the analysis already left: the findings, the message, what the scripts resolve to (every address
they fetch and what they do with it) and the files inside. Fixed sentences, no AI: each line keeps the ids of the findings it comes from,
so the page can show them. A line that is worked out and not seen says so (``deduced``).

Values from the case go between two ``MARK`` characters: the page shows them apart, always as text.

For messages, documents, web pages and scripts. A program keeps the list of steps of the verdict."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from . import behaviours, verdict

MARK = "\x02"
MAX_STEPS = 6
_SCRIPTS = ("vbscript", "powershell", "javascript", "batch", "python", "script")
_PROGRAMS = {"pe", "elf", "macho", "dotnet", "golang", "java", "apk", "registry", "memdump", "msi", "devpkg", "c2"}
_READS = {"email", "word", "excel", "powerpoint", "ooxml", "ole", "rtf", "pdf", "html", "onenote", "shortcut", "archive", *_SCRIPTS}
_SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}

# What a file does, by rule: the first that fits, told in this order after its name.
_CLAUSES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(rx), text) for rx, text in (
    (r"\w*double_extension|disguised_binary|pe_masquerade|rtf_disguised_extension|polyglot\w*|\w*fake_header", "is not the kind of file it seems"),
    (r"(?:msi_)?dll_sideloading", "makes a legitimate program load its own library"),
    (r"msi_decoy_installer|embedded_interpreter\w*|npm_command_hijack|vscode_theme\w*", "passes itself off as something harmless"),
    (r"enable_content_lure", "asks the reader to enable the macros"),
    (r"\w*clickfix", "tells the reader to paste a command and run it"),
    (r"pdf_click_lure|pdf_page_is_a_link|phishing_lure_layout", "asks the reader to click on it"),
    (r"equation_editor", "attacks the Equation Editor of Word when opened"),
    (r"pdf_known_cve|pdf_js_exploit\w*|js_heap_spray", "attacks the PDF reader when opened"),
    (r"\w*remote_template|ole2link|objupdate\w*|remote_field\w*|library_remote\w*|office_unc\w*|url_unc\w*|pdf_unc\w*|webservice|vsto_addin", "loads a remote file when opened"),
    (r"olevba_autoexec|mraptor\w*|xlm_auto_open|dde_auto|auto_javascript|open_action|pdf_js_export_launch|onenote_embedded_file", "runs code when opened"),
    (r"html_smuggling", "builds a file inside the browser and saves it"),
    (r"html_credential_form|html_exfil\w*|html_typed\w*|html_victim\w*|html_identity\w*", "shows a page that takes what the reader types"),
    (r"html_payment_form", "asks for the card or a payment"),
    (r"embedded_(?:pe|program|ole)\w*|payload_malicious\w*|stego:payload|lnk_appended\w*|package_object", "carries another program or file inside"),
))
_LATER: tuple[tuple[str, str], ...] = (           # by behaviour, after what it downloads
    ("inject", "runs code in memory or through another program"), ("admin", "asks for administrator rights"), ("persist", "changes the computer to stay on it"),
    ("evade", "avoids the antivirus, the logs or whoever analyses it"), ("steal", "takes passwords or data"), ("damage", "damages or abuses the computer"),
    ("remote", "lets another computer in"))
_LURES: tuple[tuple[str, str], ...] = (
    ("bec_bank_details_change", "announces new bank details"), ("bec_urgent_payment", "asks for an urgent payment"), ("callback_phishing", "asks to call a phone number"),
    ("device_code_phishing", "asks to type a code on a real sign-in page"), ("html_clickfix", "tells the reader to paste a command and run it"),
    ("password_protected_attachment", "gives the password of its attachment, so that filters cannot open it"), ("calendar_invite_links", "brings a calendar invitation with links"),
    ("rmm:mention", "offers a remote-access tool"), ("mailto_freemail_in_body", "asks to answer to a free e-mail account"))


def q(value: Any, n: int = 160) -> str:
    """A value of the case, marked to be shown apart."""
    s = re.sub(r"[\x00-\x1f\x7f]+", " ", str(value or "")).strip()
    return f"{MARK}{s[:n - 1] + '…' if len(s) > n else s}{MARK}"


def _and(items: list[str]) -> str:
    return items[0] if len(items) == 1 else f"{', '.join(items[:-1])} and {items[-1]}" if items else ""


def _step(text: str, found: list[dict[str, Any]], **more: Any) -> dict[str, Any]:
    text = text[:1].upper() + text[1:]
    return {"text": text if text.endswith((".", "!")) else f"{text}.", "ids": list(dict.fromkeys(str(f["id"]) for f in found if f.get("id"))), **more}


def _host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


_OWN_LAYER = re.compile(r"decrypted_|.*\.(?:polyglot|piece)\w*\.\w+$")      # a layer decoded from the file itself: it is told as the file


def _stored(modules: dict[str, Any]) -> dict[str, str]:
    """Stored path → name of the first-level file it belongs to."""
    out: dict[str, str] = {}

    def walk(nodes: Any, top: str) -> None:
        for n in nodes if isinstance(nodes, list) else []:
            name = top or str(n.get("filename") or "")
            if n.get("stored_path"):
                out[str(n["stored_path"])] = name
            walk(n.get("children"), name)
    walk((modules.get("nested") or {}).get("tree"), "")
    return out


def _file_of(location: Any, stored: dict[str, str], main: str) -> str:
    loc = str(location or "")
    name = loc[7:].split(" › ")[0] if loc.startswith("nested:") else stored.get(loc[5:], main) if loc.startswith("file:") else main
    return main if _OWN_LAYER.match(name) else name


def _downloads(modules: dict[str, Any], stored: dict[str, str], main: str) -> list[dict[str, Any]]:
    """Each address the scripts fetch, once: the entry that says most about what is done with it."""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for m in _SCRIPTS:
        for s in (modules.get(m) or {}).get("scripts") or []:
            for d in (s.get("resolution") or {}).get("downloads") or []:
                if not d.get("resolved", True) or "." not in _host(str(d.get("url") or "")):
                    continue
                use, url = str(d.get("use") or ""), str(d["url"])
                kind = ("open" if "navigates" in use else "run" if re.search(r"runs it as code|loads it|installs it", use) else "save_run" if "then runs it" in use
                        else "save" if re.match(r"save", use) else "get")
                e = {"url": url, "kind": kind, "to": str(d.get("saved_to") or ""), "file": _file_of(s.get("location"), stored, main)}
                key = (e["file"], url)
                if key not in out or _WEIGHT[kind] < _WEIGHT[out[key]["kind"]]:
                    out[key] = e
    return sorted(out.values(), key=lambda e: _WEIGHT[e["kind"]])


_WEIGHT = {"save_run": 0, "run": 1, "save": 2, "open": 3, "get": 4}


def _short_path(path: str) -> str:
    return re.sub(r"(?i)^c:\\users\\[^\\]+\\appdata\\local\\temp", "%TEMP%", path)


def _fetch_text(d: dict[str, Any]) -> str:
    url, to = q(d["url"]), f" as {q(_short_path(d['to']))}" if d["to"] else ""
    return {"save_run": f"downloads {url}, saves it{to} and runs it", "run": f"downloads {url} and runs it without leaving a file",
            "save": f"downloads {url} and saves it{to}", "open": f"opens {url} in the browser", "get": f"connects to {url}"}[d["kind"]]


def _fakes(modules: dict[str, Any]) -> dict[str, str]:
    """Domain that imitates another → what it imitates."""
    return {str(m["candidate_registrable"]): str(m.get("reference") or "") for m in (modules.get("domainsim") or {}).get("matches") or [] if m.get("candidate_registrable")}


def _sender(found: list[dict[str, Any]], email: dict[str, Any], mail: dict[str, Any], modules: dict[str, Any]) -> dict[str, Any] | None:
    a = email.get("addresses") or {}
    domain = str(a.get("from") or "").lower().rpartition("@")[2]
    proof = [f for f in found if behaviours.of(f) == "sender" or f["rule"] == "lookalike_domain" or (f["rule"] == "domain_similar_in_case" and domain and domain in str(f.get("detail")).lower())]
    if not a.get("from") or not proof:
        return None
    rules = {f["rule"] for f in proof}
    facts = (mail.get("engine") or {}).get("facts") or {}
    name = str(a.get("from_display") or "")
    out = f"An e-mail says it comes from {q(a['from'])}" + (f", as {q(name, 60)}" if name and rules & {"executive_display_name_external", "brand_display_name_mismatch"} else "")
    fails = [n for n, r in (("SPF", r"spf_(?:soft)?fail"), ("DKIM", r"dkim_(?:fail|body_hash_mismatch)"), ("DMARC", r"dmarc_fail")) if any(re.fullmatch(r, x) for x in rules)]
    also = [f"{_and(fails)} {'fail' if len(fails) > 1 else 'fails'}"] if fails else []
    if (facts.get("reply_to") or {}).get("differs"):
        also.append(f"the replies go to {q(facts['reply_to'].get('address') or a.get('reply_to'))}")
    if rules & {"thread_hijack_injected_participant", "fake_reply_thread"}:
        also.append("it passes itself off as part of a conversation")
    if "ms_classified_phishing" in rules:
        also.append("Microsoft had already marked it as phishing")
    near = next((f for f in proof if f["rule"] == "domain_similar_in_case"), None)
    if near:
        other = next((d for d in re.findall(r"[\w-]+(?:\.[\w-]+)+", str(near["detail"]).lower()) if d != domain), "")
        also.append(f"its domain is almost the same as {q(other)}, also in the message" if other else "its domain is almost the same as another one in the message")
    if any(x.get("domain") and a["from"].lower().endswith(str(x["domain"])) for x in mail.get("lookalikes") or []):
        ref = next((r for reg, r in _fakes(modules).items() if a["from"].lower().endswith(reg)), "")
        also.append(f"its domain imitates {q(ref) if ref else 'a known one'}")
    return _step(out + (f". {_and(also)[:1].upper()}{_and(also)[1:]}" if also else ""), proof)


def _lure(found: list[dict[str, Any]], mail: dict[str, Any], modules: dict[str, Any], own: str) -> dict[str, Any] | None:
    """What the message asks for and where its links lead."""
    rules = {f["rule"] for f in found}
    asks = [text for rule, text in _LURES if rule in rules]
    urls = [("QR code", str(x.get("text") or "")) for x in mail.get("qr") or []] + [("link", str(x.get("original") or "")) for x in mail.get("decoded_urls") or []]
    urls += [("link", f"https://{d}/") for d in ((mail.get("engine") or {}).get("facts") or {}).get("links", {}).get("domains") or []]
    hosts: dict[str, set[str]] = {}
    for kind, url in urls:
        if (h := _host(url)) and h != own and not own.endswith(f".{h}"):
            hosts.setdefault(h, set()).add(kind)
    proof = [f for f in found if behaviours.of(f) in ("lure", "phish", "disguise") and f["rule"] not in ("lookalike_domain", "dangerous_attachment", "double_extension")]
    imitates = next(((h, ref) for h in hosts for reg, ref in _fakes(modules).items() if (h == reg or h.endswith(f".{reg}"))), None)
    if imitates:
        proof += [f for f in found if f["rule"] == "lookalike_domain"]
    phish = [f for f in proof if behaviours.of(f) == "phish"]
    target = imitates[0] if imitates else next(iter(hosts), "") if phish else ""
    text = f"it {_and(asks)}" if asks else ""
    if target:
        by = sorted(hosts[target], reverse=True)
        where = f"its {_and([b if n == 0 else f'its {b}' for n, b in enumerate(by)])} {'lead' if len(by) > 1 else 'leads'} to {q(target)}"
        where += f", which imitates {q(imitates[1])}" if imitates else ""
        text = f"{text}. {where[0].upper()}{where[1:]}" if text else where
    return _step(text, proof) if text and proof else None


_MILD = {"run", "persist", "evade", "admin"}


def _acts(found: list[dict[str, Any]]) -> set[str]:
    """What it does, without what only says how a program is built; the serious words need a serious finding."""
    said = {(behaviours.of(f), f["severity"]) for f in found if not re.match(r"pe_section|lief_|shellcode_patterns", f["rule"])}
    return {b for b, severity in said if severity == "high" or b in _MILD}


def _file_step(name: str, found: list[dict[str, Any]], fetched: list[dict[str, Any]], *, brief: bool = False) -> dict[str, Any] | None:
    """One file, in one sentence or two. ``brief``: for the ones that go under "also"."""
    said = [text for rx, text in _CLAUSES if any(rx.fullmatch(f["rule"]) for f in found)]
    if any("remote file" in s for s in said) and "runs code when opened" in said and brief:
        said.remove("runs code when opened")
    acts = _acts(found)
    if any("legitimate program" in s for s in said):
        acts.discard("inject")
    said = said[:3]
    if any("asks the reader" in s or "takes what the reader types" in s for s in said):
        acts.discard("steal")
    for n in range(len(said) - 1):                                      # "loads a remote file and runs code when opened"
        if said[n].endswith(" when opened") and said[n + 1].endswith(" when opened"):
            said[n] = said[n][:-len(" when opened")]
    does = [_fetch_text(d) for d in fetched[:1 if brief else 2]]
    after = [text for b, text in _LATER if b in acts][:1 if brief else 3]
    if not said and not does:
        if "run" in acts:
            said = ["runs programs or commands"]
        elif after:
            said, after = after, []
        else:
            return None
    first = _and(said) if said else does.pop(0)
    text = f"{q(name, 80)} {first}"
    for n, d in enumerate(does):
        text += f". It {'also ' if n or not said else ''}{d}"
    if after:
        text += f". It {'also ' if said or does else ''}{_and(after)}"
    return _step(text, [f for f in found if behaviours.of(f) not in ("about", "other", "locked")])


def _families(modules: dict[str, Any], found: list[dict[str, Any]]) -> dict[str, Any] | None:
    proof = [f for f in found if f["rule"].startswith("c2:") and f["rule"] != "c2:dynamic_analysis"]
    fam = verdict._families(modules, set())
    if not fam or not proof:
        return None
    servers = [s for f in fam for s in f["servers"]][:3]
    return _step(f"it is recognised as {_and([q(f['name']) for f in fam[:3]])}" + (f", which talks to {_and([q(s) for s in servers])}" if servers else ""), proof)


def _after(found: list[dict[str, Any]], fetched: list[dict[str, Any]], shown: int) -> dict[str, Any] | None:
    """What it is after: worked out, never seen."""
    rules, acts = {f["rule"] for f in found}, _acts(found)
    goals = []
    if rules & {"bec_bank_details_change", "bec_urgent_payment"}:
        goals.append("a payment to another account")
    if any(re.fullmatch(r"html_(?:credential|exfil|typed|victim)\w*|device_code\w*|lookalike_domain|script_password_prompt|link_credential\w*", r) for r in rules):
        goals.append("passwords")
    if any(d["kind"] in ("save_run", "run") for d in fetched) or acts & {"inject", "remote"} or "equation_editor" in rules:
        goals.append("control of the computer")
    if "callback_phishing" in rules:
        goals.append("getting the reader on the phone")
    if any("ransom" in r for r in rules):
        goals.append("money for giving the files back")
    return _step(f"it seems to be after {_and(goals)}", [], deduced=True, source=f"From {'line 1' if shown == 1 else f'lines 1 to {shown}'}") if goals and shown else None


def _missing(findings: list[dict[str, Any]], modules: dict[str, Any], fetched: list[dict[str, Any]], steps_run: list[dict[str, Any]], stored: dict[str, str], main: str) -> list[dict[str, str]]:
    """What could not be seen, and what to do about each thing."""
    out: list[dict[str, str]] = []

    def add(text: str, do: str, go: str = "") -> None:
        if len(out) < 6 and not any(x["text"] == text for x in out):
            out.append({"text": text, "do": do, "go": go})
    away = list(dict.fromkeys(d["url"] for d in fetched if d["kind"] in ("save_run", "run", "save")))
    if away:
        names = [q(u) for u in away[:3]] + ([f"{len(away) - 3} more"] if len(away) > 3 else [])
        add(f"{_and(names)} {'is' if len(away) == 1 else 'are'} not in the case: {'it is' if len(away) == 1 else 'they are'} what would run next.", "Check the address from IOCs, or get the file and analyse it" if len(away) == 1 else "Check the addresses from IOCs, or get the files and analyse them", "iocs")
    for f in findings:
        rule, detail = str(f.get("rule") or ""), str(f.get("detail") or "")
        inside = str(f.get("location") or "").removeprefix("nested:").split(" › ")
        name = f"A file inside {q(inside[0], 80)}" if len(inside) > 1 and rule == "pe_malformed" else q(_file_of(f.get("location"), stored, main), 80)
        if rule.startswith("encrypted_") and rule != "encrypted_default_password" or rule == "overlay_encrypted":
            add(f"{name} is encrypted and could not be opened.", "Give its password at the top of the case")
        elif rule == "pe_malformed":
            add(f"{name} has a damaged header and could not be read whole.", "Look at it in Hex")
        elif rule in ("msi_not_extracted", "archive_not_extracted"):
            add(f"{name} could not be unpacked.", "Look at what the finding says", "findings")
        elif verdict._UNREAD.search(rule) or (verdict._NOT_OPENED.search(detail) and f.get("severity") != "info"):
            packed = re.search(r"pack|protector|garble|obfuscated|no_imports|dynamic_analysis", rule)
            add(f"{name}: {verdict.plain(detail)[:180].rstrip('.')}.", "Run it in Dynamic to see what it does" if packed else "Look at what the finding says", "" if packed else "findings")
    for m in _SCRIPTS:
        for s in (modules.get(m) or {}).get("scripts") or []:
            for u in (s.get("resolution") or {}).get("unresolved") or []:
                add(f"{q(_file_of(s.get('location'), stored, main), 80)}: {str(u.get('why') or 'a value could not be worked out').rstrip('.')}.", "Run it in Dynamic to see the value")
    for s in steps_run:
        if s.get("status") in ("error", "timeout"):
            add(f"This step failed: {str(s.get('step') or '')[:120]}.", "Analyse the case again")
    return out


def build(findings: list[dict[str, Any]], modules: dict[str, Any] | None = None, steps_run: list[dict[str, Any]] | None = None, name: str = "",
          level: str = "malicious") -> dict[str, Any]:
    """``{steps: [{text, ids, also?, deduced?, source?}], named: [{type, value, what}], missing: [{text, do, go}], not_run: […]}`` from the marked findings of a case."""
    modules = modules or {}
    alive = [f for f in findings if not f.get("silenced") and (f.get("mark") or {}).get("state") not in ("false_positive", "informational")]
    found = sorted((f for f in alive if f.get("rule") and (f.get("severity") in ("high", "medium") or f["rule"] == "domain_similar_in_case")), key=lambda f: _SEV[f["severity"]])
    stored = _stored(modules)
    fetched = _downloads(modules, stored, name) if found else []
    steps: list[dict[str, Any]] = []
    if set(modules) & _READS and ("email" in modules or not set(modules) & (_PROGRAMS - {"c2", "golang"})):
        steps = _tell(found, modules, fetched, stored, name, level == "malicious" or (level == "suspicious" and "email" in modules))
    asked = [(k, n) for k, n in (("yara", "YARA"), ("c2", "C2 configuration"), ("ml", "Machine Learning")) if k not in modules]
    return {"steps": steps, "named": _named(modules, fetched, found) if steps else [], "missing": _missing(alive, modules, fetched, steps_run or [], stored, name), "not_run": [n for _k, n in asked]}


def _named(modules: dict[str, Any], fetched: list[dict[str, Any]], found: list[dict[str, Any]]) -> list[dict[str, str]]:
    """The indicators the story names, with the part each one plays: ``{type, value, what}``. The domain that is imitated is not one."""
    out: list[dict[str, str]] = []

    def add(kind: str, value: Any, what: str) -> None:
        if value and not any(x["value"] == str(value) for x in out):
            out.append({"type": kind, "value": str(value), "what": what})
    a, mail = (modules.get("email") or {}).get("addresses") or {}, modules.get("mailrules") or {}
    if any(behaviours.of(f) == "sender" or f["rule"] in ("lookalike_domain", "domain_similar_in_case") for f in found):
        add("email", a.get("from"), "Sender it shows")
        if ((mail.get("engine") or {}).get("facts") or {}).get("reply_to", {}).get("differs"):
            add("email", a.get("reply_to"), "Where the replies go")
    if modules.get("email") and any(behaviours.of(f) == "phish" or f["rule"] == "lookalike_domain" for f in found):
        fakes = _fakes(modules)
        urls = [(str(x.get("text") or ""), "QR code") for x in mail.get("qr") or []] + [(str(x.get("original") or ""), "Link") for x in mail.get("decoded_urls") or []]
        urls += [(str(u), "Link") for u in (modules.get("email") or {}).get("html_links") or []]
        for url, what in urls:
            if any(_host(url) == reg or _host(url).endswith(f".{reg}") for reg in fakes):
                add("url", url, f"{what} of the message")
    does = {"save_run": "Downloaded and run by", "run": "Downloaded and run by", "save": "Downloaded by", "open": "Opened by", "get": "Contacted by"}
    for d in fetched[:8]:
        add("url", d["url"], f"{does[d['kind']]} {q(d['file'], 80) if d['file'] else 'the message'}")
    for f in verdict._families(modules, set()):
        for s in f["servers"][:4]:
            add("server", s, f"Server of {f['name']}")
    return out


def of_case(paths: Any, name: str, level: str) -> dict[str, Any]:
    """The story of a case as it stands now, marks included."""
    from . import marks as marks_service
    from .storage import read_json
    found = marks_service.apply(marks_service.case_findings(paths), marks_service.read_marks(paths))["findings"]
    summary = read_json(paths.summary) or {}
    needed = {*_READS, "nested", "mailrules", "c2"}                     # the others only have to be there
    modules = {m: (read_json(paths.subresult(m)) or {}) if m in needed else {} for m in summary.get("modules_run") or []}
    modules["domainsim"] = read_json(paths.subresult("domainsim")) or {}
    return build(found, modules, summary.get("steps"), name, level)


def _tell(found: list[dict[str, Any]], modules: dict[str, Any], fetched: list[dict[str, Any]], stored: dict[str, str], name: str, guess: bool) -> list[dict[str, Any]]:
    steps: list[dict[str, Any] | None] = []
    email, mail = modules.get("email") or {}, modules.get("mailrules") or {}
    by_file: dict[str, list[dict[str, Any]]] = {}
    for f in found:
        by_file.setdefault(_file_of(f.get("location"), stored, "" if email else name), []).append(f)
    if email:
        message = by_file.pop("", [])
        own = _host(f"https://{str((email.get('addresses') or {}).get('from') or '').rpartition('@')[2]}/")
        steps += [_sender(message, email, mail, modules), _lure(message, mail, modules, own)]
        for f in message:                                              # what the mail rules say about an attachment goes with it
            for file in {str(a.get("filename") or "") for a in email.get("attachments") or []} - {""}:
                if f["rule"] in ("double_extension", "dangerous_attachment") and file in f"{f.get('detail')} {f.get('location')} {f.get('evidence')}":
                    by_file.setdefault(file, []).append(f)
    told = []
    for file, fs in by_file.items():
        mine = [d for d in fetched if d["file"] == file]
        if _file_step(file or name, fs, mine):
            weight = (min(_WEIGHT[d["kind"]] for d in mine) if mine else 5, _SEV[fs[0]["severity"]], -len(fs))
            told.append((weight, file or name, fs, mine))
    told.sort(key=lambda t: t[0])
    if len(told) > 1 and not email:                                    # the file of the case first, then the worst of what it carries
        told.sort(key=lambda t: t[1] != name)
    lead = 2 if len(told) > 1 and not email and told[0][1] == name else 1
    steps += [_file_step(file, fs, mine) for _w, file, fs, mine in told[:lead]]
    if told[lead:]:
        steps[-1] = {**(steps[-1] or {}), "also": [r for r in (_file_step(f, fs, m, brief=True) for _w, f, fs, m in told[lead:lead + 8]) if r], "others": len(told) - lead}
    steps.append(_families(modules, found))
    real = [s for s in steps if s][:MAX_STEPS - 1]
    end = _after(found, fetched, len(real)) if guess else None
    return real + ([end] if end else [])
