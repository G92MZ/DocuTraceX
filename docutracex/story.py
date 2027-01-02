"""What happened here: the story of a case in a few lines, and what could not be seen.

Built when a case is read, from what the analysis already left: the findings, the message, what the scripts resolve to (every address
they fetch and what they do with it) and the files inside. Fixed sentences, no AI: each line keeps the ids of the findings it comes from,
so the page can show them. A line that is worked out and not seen says so (``deduced``).

Values from the case go between two ``MARK`` characters: the page shows them apart, always as text.

For messages, documents, web pages, scripts, archives, packages and programs. A registry hive keeps the list of steps
of the verdict."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from . import behaviours, verdict

MARK = "\x02"
MAX_STEPS = 6
_SCRIPTS = ("vbscript", "powershell", "javascript", "batch", "python", "script")
_NOT_TOLD = {"registry"}
_READS = {"email", "word", "excel", "powerpoint", "ooxml", "ole", "rtf", "pdf", "html", "onenote", "shortcut", "archive", *_SCRIPTS}
_SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}

# What a file does, by rule: the first that fits, told in this order after its name.
_CLAUSES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(rx), text) for rx, text in (
    (r"\w*double_extension|disguised_binary|rtf_disguised_extension|polyglot\w*|\w*fake_header", "is not the kind of file it seems"),
    (r"(?:msi_)?dll_sideloading", "makes a legitimate program load its own library"),
    (r"msi_decoy_installer|embedded_interpreter\w*|npm_command_hijack|vscode_theme\w*", "passes itself off as something harmless"),
    (r"enable_content_lure", "asks the reader to enable the macros"),
    (r"svg_acts_as_page", "is a picture that behaves as a web page"),
    (r"html_consentfix", "asks for the address of a real sign-in, which opens the account"), (r"html_applescript_link", "opens a script ready to run on a Mac"),
    (r"\w*(?:click|file)fix|html_copied_command", "tells the reader to paste a command and run it"),
    (r"pdf_click_lure|pdf_page_is_a_link|phishing_lure_layout", "asks the reader to click on it"),
    (r"equation_editor", "attacks the Equation Editor of Word when opened"),
    (r"pdf_known_cve|pdf_js_exploit\w*|js_heap_spray", "attacks the PDF reader when opened"),
    (r"\w*remote_template|ole2link|objupdate\w*|remote_field\w*|library_remote\w*|office_unc\w*|url_unc\w*|pdf_unc\w*|webservice|vsto_addin", "loads a remote file when opened"),
    (r"olevba_autoexec|mraptor\w*|xlm_auto_open|dde_auto|auto_javascript|open_action|pdf_js_export_launch|onenote_embedded_file", "runs code when opened"),
    (r"repo_runs_on_open|repo_container_runs", "runs a command when its folder is opened"), (r"repo_ai_hook|repo_ai_instructions", "gives orders to the AI assistant that works in it"),
    (r"repo_git_runs", "runs a command when Git is used in it"), (r"repo_build_runs", "runs a command when it is built or installed"), (r"npm_gyp_command", "runs a command when it is installed, out of the usual place"),
    (r"repo_code_out_of_sight|devpkg_invisible_code", "has code where an editor does not show it"),
    (r"js_chain_\w+", "asks a blockchain what to run"), (r"renpy:loader", "is a game whose script opens and runs another program"),
    (r"html_smuggling", "builds a file inside the browser and saves it"),
    (r"html_credential_form|html_exfil\w*|html_typed\w*|html_victim\w*|html_identity\w*", "shows a page that takes what the reader types"),
    (r"html_payment_form", "asks for the card or a payment"),
    (r"embedded_(?:pe|program|ole)\w*|payload_malicious\w*|pdf_hidden_payload|stego:\w+|renpy:payload|donut:\w+|lnk_appended\w*|package_object", "carries another program or file inside"),
))
# What a program does, by rule, told in this order. It is what it carries or is able to do: nobody has run it.
_PROGRAM: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(rx), text) for rx, text in (
    (r"pe_signature_lost", "was changed after being signed"),
    (r"pe_unpacked", "was packed (it was opened here)"),
    (r"pe_packed|pe_protector|pe_code_virtualised|pe_code_obfuscated|pe_packer_section|lief_elf_packed|dotnet:(?:obfuscator|reactor|babel|confuser_constants)|go:(?:garble|random_names)|pe_nonsense_text|pe_bloated", "hides its code"),
    (r"dotnet:(?:resource_\w+|bitmap_payload|packed_payload)|pe_embedded_pe|pe_encrypted_resource|lief_overlay_encrypted|stego:\w+|renpy:payload|donut:\w+|pyinstaller_bundled_files|embedded_(?:pe|program)\w*", "carries another program or data hidden inside"),
    (r"pyinstaller_\w+", "is a Python script turned into a program"), (r"ahk_script", "is an AutoHotkey script turned into a program"),
    (r"(?:msi_)?dll_sideloading|lief_forwarded_exports", "makes a legitimate program load its own library"),
    (r"msi_decoy_installer", "installs a real program so that the user sees what they expect"), (r"msi_runs_from_user_folder", "starts programs from the temporary folder"), (r"msi_embedded_interpreter", "brings an interpreter to run its own script"),
    (r"npm_command_hijack|vscode_theme_with_code", "passes itself off as something harmless"), (r"npm_install_code|vscode_activation_code", "runs code by itself"), (r"npm_remote_dependency|browser_own_updates", "brings parts from another address"),
    (r"browser_remote_code", "runs code that it downloads"), (r"browser_wide_access", "can read and change every page"), (r"browser_removes_protection", "takes the protections off the pages"),
    (r"pe_download_run|java_dropper|dotnet:downloads_and_runs|ifps_download_execute", "can download a program and run it"),
    (r"dotnet:(?:assembly_load|decrypts_and_runs)|java_defineclass|go:memory_loader", "loads code in memory"),
    (r"go:takes_browser_data", "takes what the browsers keep: passwords, cookies, cards"), (r"go:takes_wallets", "takes cryptocurrency wallets"),
    (r"go:takes_messengers", "takes the sessions of Discord, Telegram or Steam"), (r"go:swaps_wallets", "swaps the cryptocurrency address that is copied"),
    (r"go:ransomware", "deletes the copies that would let files be restored, as ransomware does"), (r"go:hidden_desktop", "can use the computer from a desktop that nobody sees"), (r"go:detects_(?:sandbox|analysis)", "checks whether it is being analysed"),
    (r"pe_inject_imports|dotnet:pinvoke_injection", "can put code in other programs"),
    (r"java_webshell", "runs the commands that arrive in a web request"), (r"java_exec|java_resolved_exec|java_script_engine|ifps_execute|msi_custom_action", "can run commands"),
    (r"pe_spy_imports", "can record the keyboard"), (r"lief_manifest_autoelevate", "asks for administrator rights without a warning")))
_COMMAND = re.compile(r"carries a command: ([^·(]{4,120})")            # the text of a rule about a command inside a program
_ORDERS = {"cmd_task_loose": "schedules a task that runs a script or a file from a user folder", "cmd_service_loose": "installs a service that runs a script or a file from a user folder", "cmd_bits_job": "leaves a BITS job that runs a program",
           "cmd_clickfix": "is written to be pasted by the user", "cmd_filefix": "is written to be pasted by the user", "sh_cron": "schedules a job", "sh_service": "installs something that starts by itself", "sh_miner": "mines cryptocurrency"}       # the ones that do not start with a verb
_CHANNELS = ("SMTP", "FTP", "Telegram", "Discord", "HTTP")               # only the name: the setting itself may be a password or a token
# What the family readers call a family → what it is
_FAMILY_KIND = {"rat": "a program to control the computer from outside", "beacon": "a program to control the computer from outside", "stealer": "a stealer: it takes passwords and data", "loader": "a loader: it brings another program",
                "stager": "a first part that brings the next one", "payload": "a payload that runs one order", "rmm": "a remote-access tool, legitimate when somebody of the organisation installed it", "indicators": ""}
_LATER: tuple[tuple[str, str], ...] = (           # by behaviour, after what it downloads
    ("inject", "runs code in memory or through another program"), ("admin", "asks for administrator rights"), ("persist", "changes the computer to stay on it"),
    ("evade", "avoids the antivirus, the logs or whoever analyses it"), ("steal", "takes passwords or data"), ("damage", "damages or abuses the computer"),
    ("remote", "lets another computer in"))
_LURES: tuple[tuple[str, str], ...] = (
    ("bec_bank_details_change", "announces new bank details"), ("bec_urgent_payment", "asks for an urgent payment"), ("bec_payroll_change", "asks to pay a salary into another account"),
    ("bec_availability_probe", "asks if the reader is there for a task, and not to be called"), ("bec_channel_move", "asks for a phone number or to go on in WhatsApp"),
    ("advance_fee_fraud", "promises an inheritance or a donation"), ("extortion_demand", "threatens the reader and asks for cryptocurrency"),
    ("prize_lure", "says the reader has won something"), ("gambling_crypto_lure", "offers a casino bonus or crypto coins"), ("callback_phishing", "asks to call a phone number"),
    ("device_code_phishing", "asks to type a code on a real sign-in page"), ("html_clickfix", "tells the reader to paste a command and run it"), ("html_filefix", "tells the reader to paste a command in the File Explorer"), ("html_applescript_link", "opens a script ready to run on a Mac"), ("html_consentfix", "asks for the address of a real sign-in, which opens the account"),
    ("calendar_alarm_program", "brings a calendar invitation whose reminder opens a program"), ("calendar_program", "brings a calendar invitation with a program"), ("password_protected_attachment", "gives the password of its attachment, so that filters cannot open it"), ("calendar_invite_links", "brings a calendar invitation with links"),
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
    name = (loc[7:].split(" › ")[0] if loc.startswith("nested:") else stored.get(loc[5:], main) if loc.startswith("file:") else stored.get(loc) or
            (loc[9:].split(" › ")[0] if loc.startswith("nested › ") else main))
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


_KIND_RULES = {"dotnet:identified", "go:identified", "pe_image", "lief_elf", "lief_macho", "macho_image"}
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
    out = f"An e-mail says it comes from {q(a['from'])}" + (f", as {q(name, 60)}" if name and rules & {"executive_display_name_external", "brand_display_name_mismatch", "brand_impersonation_link"} else "")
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


def _what(alive: list[dict[str, Any]], modules: dict[str, Any], main: bool) -> str:
    """What a file is, when it is a program: "a .NET program". Empty if it is not one."""
    rules = {f["rule"]: str(f.get("detail") or "") for f in alive if f.get("rule")}
    if main and modules.get("devpkg"):
        label = str(modules["devpkg"].get("label") or "package")
        label = label if label[1:2].isupper() else label[:1].lower() + label[1:]
        return f"{'an' if label.startswith(('a', 'e', 'i', 'o', 'npm')) else 'a'} {label}"
    if main and modules.get("java"):
        return "a Java program"
    if main and modules.get("pyinstaller"):
        return "a program made with Python"
    if any(r.startswith("msi_") for r in rules) and "pe_image" not in rules:
        return "a Windows installer"
    if "dotnet:identified" in rules:
        return "a .NET program"
    if "go:identified" in rules:
        return "a Go program"
    if "pe_image" in rules:
        return "a Windows library" if "PE DLL" in rules["pe_image"] else "a Windows program"
    return next((text for r, text in (("lief_elf", "a Linux program"), ("lief_macho", "a macOS program"), ("macho_image", "a macOS program")) if r in rules),
                _MIMES.get(str((modules.get("file") or {}).get("detected_mime") or ""), "") if main else "")


_MIMES = {"application/vnd.microsoft.portable-executable": "a Windows program", "application/x-dosexec": "a Windows program", "application/x-executable": "a Linux program", "application/x-elf": "a Linux program",
          "application/x-pie-executable": "a Linux program", "application/x-sharedlib": "a Linux library", "application/x-mach-binary": "a macOS program"}


def _program_step(name: str, what: str, found: list[dict[str, Any]], *, brief: bool = False) -> dict[str, Any] | None:
    """A program, in one or two sentences: what it is, what it hides and what it is able to do."""
    said: list[str] = []
    proof: list[dict[str, Any]] = []
    for rx, text in _PROGRAM:
        got = [f for f in found if rx.fullmatch(f["rule"])]
        if got and not (text == "hides its code" and "was packed (it was opened here)" in said):
            said.append(text)
        proof += got
    orders = {_ORDERS.get(f["rule"]) or m[1].strip().replace(", or ", " or "): f for f in found if (m := _COMMAND.search(str(f.get("detail") or "")))}
    proof += orders.values()
    if not said and not orders:
        return None
    if made := next((x for x in said if x.startswith("is a")), ""):        # "is a Python script turned into a program" says it better
        said.remove(made)
        what = made[3:]
    first, rest = said[:3], said[3:5]
    text = f"{q(name, 80)} is {what}{f' that {_and(first)}' if first else ''}"
    if rest and not brief:
        text += f". It {_and(rest)}"
    if orders:
        text += ". It carries " + _and([f"{'another' if n else 'an order'} that {x}" for n, x in enumerate(list(orders)[:1 if brief else 3])])
    return _step(text, proof)


_SECRET = re.compile(r"(?i)(/webhooks/\d+/|/bot\d+:)[\w-]+")               # the key that goes in an address: in the C2 tab, not in the story


def _families(modules: dict[str, Any], found: list[dict[str, Any]], subject: str = "it") -> list[dict[str, Any]]:
    """The family, and what its own settings say: where it installs itself, how it stays, what it takes."""
    proof = [f for f in found if f["rule"].startswith("c2:") and f["rule"] != "c2:dynamic_analysis"]
    dropped = {str(c.get("finding_id")) for c in (modules.get("c2") or {}).get("configs") or []} - {str(f.get("id")) for f in proof}
    fam = verdict._families(modules, dropped)
    if not fam or not proof:
        return []
    configs = [c for c in modules["c2"]["configs"] if c.get("family") and str(c.get("finding_id")) not in dropped and c.get("kind") != "dynamic_analysis"]
    servers = list(dict.fromkeys(_SECRET.sub(r"\1…", s) for f in fam for s in f["servers"]))
    kind = next((_FAMILY_KIND[k] for c in configs if _FAMILY_KIND.get(k := str(c.get("kind") or "").lower())), "")
    names = _and([q(f["name"]) for f in fam[:3]])
    if not servers and all(str(c.get("kind")) == "indicators" for c in configs):
        text = f"{subject} has signs of {names}, but its settings were not read"
    else:
        text = f"{subject} is recognised as {names}{f', {kind}' if kind and len(fam) == 1 else ''}"
        if servers:
            more = f" and {len(servers) - 3} more" if len(servers) > 3 else ""
            text += f". It talks to {_and([q(x) for x in servers[:3]]) if not more else ', '.join(q(x) for x in servers[:3]) + more}"
    out = [_step(text, proof)]
    says = []
    summaries = [c["summary"] for c in configs if isinstance(c.get("summary"), dict)]

    def of(*keys: str) -> list[str]:
        got = [x for s in summaries for k in keys for x in (s[k] if isinstance(s.get(k), list) else [s[k]] if s.get(k) else [])]
        return list(dict.fromkeys(str(x) for x in got if str(x).strip()))
    if path := of("Install path"):
        says.append(f"it copies itself to {q(path[0])}")
    if stays := of("Persistence"):
        says.append(f"it stays on the computer with {_and([q(x, 110) for x in stays[:2]])}")
    if takes := of("Steals", "Credential sources"):
        says.append(f"it takes {', '.join(q(x, 60) for x in takes[:4])} and {len(takes) - 4} more things" if len(takes) > 4 else f"it takes {_and([q(x, 60) for x in takes])}")
    if any("keylogger on" in x.lower() for x in of("Options")):
        says.append("it records the keyboard")
    if way := [c for c in _CHANNELS if any(c.lower() in x.lower() for x in of("Exfiltration", "Channel"))]:
        says.append(f"it sends what it takes by {_and(way[:3])}")
    if order := of("Command"):
        says.append(f"it runs {q(order[0], 140)}")
    if says:
        out.append(_step(f"its own settings say that {_and(says)}", proof))
    return out


def _after(found: list[dict[str, Any]], fetched: list[dict[str, Any]], shown: int, kinds: frozenset[str] = frozenset()) -> dict[str, Any] | None:
    """What it is after: worked out, never seen."""
    rules, acts = {f["rule"] for f in found}, _acts(found)
    goals = []
    if rules & {"bec_bank_details_change", "bec_urgent_payment"}:
        goals.append("a payment to another account")
    if any(re.fullmatch(r"html_(?:credential|exfil|typed|victim)\w*|device_code\w*|lookalike_domain|script_password_prompt|link_credential\w*|cmd_browser_data|cmd_wallets|script_keychain_access|pe_spy_imports", r) for r in rules) or "stealer" in kinds:
        goals.append("passwords")
    if any(d["kind"] in ("save_run", "run") for d in fetched) or acts & {"inject", "remote"} or "equation_editor" in rules or kinds & {"rat", "beacon", "stager", "loader"}:
        goals.append("control of the computer")
    if "callback_phishing" in rules:
        goals.append("getting the reader on the phone")
    if "sh_miner" in rules:
        goals.append("the power of the computer, to mine")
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
    read = any(f["servers"] for f in verdict._families(modules, set()))          # its settings were read: what hides its code hides nothing that matters
    opened = {_file_of(f.get("location"), stored, main) for f in findings if f.get("rule") == "pe_unpacked"}
    dark: set[str] = set()
    final: list[str] = []                                                       # programs that look like the last one, without settings to read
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
            file = _file_of(f.get("location"), stored, main)
            if packed:
                if read or file in dark or (file in opened and rule != "c2:dynamic_analysis"):
                    continue
                dark.add(file)
                if rule == "c2:dynamic_analysis" and "without a readable configuration" in detail:
                    final.append(name)
                    continue
                if rule != "c2:dynamic_analysis":
                    add(f"{name} hides its code, so what it does could only be read in part.", "Run it in Dynamic to see what it does")
                    continue
            add(f"{name}: {verdict.plain(detail)[:180].rstrip('.')}.", "Run it in Dynamic to see what it does" if packed else "Look at what the finding says", "" if packed else "findings")
    for f in findings:
        if str(f.get("rule") or "").endswith("_code_not_followed") and f.get("severity") != "low":
            at = re.search(r"\blines? \d[\d, …]*(?=:)", str(f.get("detail") or ""))
            add(f"{q(_file_of(f.get('location'), stored, main), 80)}: the code that runs{' at ' + at[0] if at else ''} could not be worked out.", "Run it in Dynamic to see it, or open its Resolution")
    if final:
        shown = final[:2] + ([f"{len(final) - 2} more"] if len(final) > 2 else [])
        add(f"{_and(shown)} {'look like final programs, but their settings' if len(final) > 1 else 'looks like the final program, but its settings'} could not be read.", "Run it in Dynamic to see what it does and where it connects")
    for m in _SCRIPTS:
        for s in (modules.get(m) or {}).get("scripts") or []:
            for u in (s.get("resolution") or {}).get("unresolved") or []:
                if str(u.get("why") or "").startswith("the code ") and any(x["text"].startswith(f"{q(_file_of(s.get('location'), stored, main), 80)}: the code that runs") for x in out):
                    continue                                     # (said already)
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
    if not set(modules) & _NOT_TOLD:
        steps = _tell(found, alive, modules, fetched, stored, name, level == "malicious" or (level == "suspicious" and "email" in modules))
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
    needed = {*_READS, "nested", "mailrules", "c2", "devpkg", "java", "msi", "file", "pyinstaller"}                     # the others only have to be there
    modules = {m: (read_json(paths.subresult(m)) or {}) if m in needed else {} for m in summary.get("modules_run") or []}
    modules["domainsim"] = read_json(paths.subresult("domainsim")) or {}
    return build(found, modules, summary.get("steps"), name, level)


def _tell(found: list[dict[str, Any]], alive: list[dict[str, Any]], modules: dict[str, Any], fetched: list[dict[str, Any]], stored: dict[str, str], name: str, guess: bool) -> list[dict[str, Any]]:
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
    every: dict[str, list[dict[str, Any]]] = {}
    for f in alive:
        every.setdefault(_file_of(f.get("location"), stored, "" if email else name), []).append(f)
    program = "" if email or modules.get("archive") and not set(modules) & {"java", "devpkg", "pyinstaller"} else _what([f for f in alive if (f.get("rule") in _KIND_RULES or str(f.get("rule")).startswith("msi_")) and not str(f.get("location") or "").startswith("nested")], modules, True)
    if program:                                                         # what comes out of a program is part of it
        by_file, every, fetched = {name: found} if found else {}, {name: alive}, [{**d, "file": name} for d in fetched]
    whats = {file: program if program else _what([f for f in fs if " › " not in str(f.get("location") or "")], modules, False) for file, fs in every.items()}

    def tell(file: str, fs: list[dict[str, Any]], mine: list[dict[str, Any]], brief: bool = False) -> dict[str, Any] | None:
        p = _program_step(file, whats[file], fs, brief=brief) if whats.get(file) else None
        if not p:
            return _file_step(file, fs, mine, brief=brief)
        if mine and not brief:
            p["text"] = f"{p['text'][:-1]}. It {_fetch_text(mine[0])}."
        return p
    for file, fs in by_file.items():
        mine = [d for d in fetched if d["file"] == file]
        if tell(file or name, fs, mine):
            weight = (min(_WEIGHT[d["kind"]] for d in mine) if mine else 5, _SEV[fs[0]["severity"]], -len(fs))
            told.append((weight, file or name, fs, mine))
    told.sort(key=lambda t: t[0])
    if len(told) > 1 and not email:                                    # the file of the case first, then the worst of what it carries
        told.sort(key=lambda t: t[1] != name)
    lead = 2 if len(told) > 1 and not email and told[0][1] == name else 1
    steps += [tell(file, fs, mine) for _w, file, fs, mine in told[:lead]]
    if told[lead:]:
        steps[-1] = {**(steps[-1] or {}), "also": [r for r in (tell(f, fs, m, True) for _w, f, fs, m in told[lead:lead + 8]) if r], "others": len(told) - lead}
    steps += _families(modules, found, "it" if any(steps) or email else q(name, 80))
    real = [s for s in steps if s][:MAX_STEPS - 1]
    kinds = frozenset(str(c.get("kind") or "").lower() for c in (modules.get("c2") or {}).get("configs") or []) if any(f["rule"].startswith("c2:") for f in found) else frozenset()
    end = _after(found, fetched, len(real), kinds) if guess else None
    return real + ([end] if end else [])
