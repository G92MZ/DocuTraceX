"""From a case to a rule: drafts of Sigma (with its CrowdStrike query) and YARA rules, when the analyst asks for them.

Nothing of the case is copied into a rule. What the case does is looked up in the tables of this file, and the rule is written with the
words of the table: a known switch of a known program, a known construct of a kind of file. So a draft cannot carry a domain, an
address, a name or a hash, and it looks for the technique and not for this one file.

A draft says what it was tried with: the behaviour of the case, a list of everyday command lines, the file itself and the programs and
pages of the app's own folder. It is still a draft: nobody has tried it with the logs of a real network."""

from __future__ import annotations

import ast
import re
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from .storage import CasePaths, read_json

LEVELS = ("informational", "low", "medium", "high", "critical")
MAX_SIGMA, MAX_YARA = 8, 6
_NS = uuid.UUID("0d4c1c0e-6f0b-4c39-9c55-7f7f2c1d9e42")                 # the same draft of the same case keeps its id
_SCRIPTS = ("vbscript", "powershell", "javascript", "batch", "python", "script")

# --- Sigma: who starts what ----------------------------------------------------------------------
# Kind of script or document → (how it is said, the programs that open it)
_HOSTS: dict[str, tuple[str, tuple[str, ...]]] = {
    "word": ("Word", ("\\WINWORD.EXE",)), "excel": ("Excel", ("\\EXCEL.EXE",)), "powerpoint": ("PowerPoint", ("\\POWERPNT.EXE",)),
    "office": ("Office", ("\\WINWORD.EXE", "\\EXCEL.EXE", "\\POWERPNT.EXE")), "onenote": ("OneNote", ("\\ONENOTE.EXE",)),
    "wsh": ("Script Host", ("\\wscript.exe", "\\cscript.exe")), "hta": ("mshta", ("\\mshta.exe",)), "batch": ("Batch File", ("\\cmd.exe",)),
    "powershell": ("PowerShell", ("\\powershell.exe", "\\pwsh.exe")), "python": ("Python", ("\\python.exe", "\\pythonw.exe")), "shortcut": ("Shortcut", ("\\explorer.exe",)),
}
_TEMP = ("\\AppData\\Local\\Temp\\", "\\AppData\\Roaming\\", "\\Users\\Public\\", "\\ProgramData\\", "\\Windows\\Temp\\")

# Program → (how it is said, its images, its switches: (what to look for in the command, how it is said, how the rule says it, ATT&CK))
_F = tuple[str, str, tuple[str, ...], str]
_PROGRAMS: dict[str, tuple[str, tuple[str, ...], tuple[_F, ...]]] = {
    "powershell": ("PowerShell", ("\\powershell.exe", "\\pwsh.exe"), (
        (r"\s[-/]w(?:i\w*)?\s+(?:h\w*|1)\b", "Hidden", (" -w hidden", " -w h ", " -wi hidden", " -win hidden", " -windowstyle hidden", " -windowstyle h ", " -w 1 "), "T1564.003"),
        (r"\s[-/]e(?:c|n\w*)?\s+[\"']?[A-Za-z0-9+/]{16}|\s[-/]enc\w*\s", "Encoded", (" -e ", " -ec ", " -en ", " -enc ", " -enco", " -encodedcommand "), "T1027.010"),
        (r"\b(?:iwr|irm|curl|wget)\b|invoke-(?:webrequest|restmethod)|downloadstring|downloadfile|downloaddata|net\.webclient|start-bitstransfer", "Download",
         ("iwr ", "irm ", "curl ", "wget ", "Invoke-WebRequest", "Invoke-RestMethod", "DownloadString", "DownloadFile", "DownloadData", "Net.WebClient", "Start-BitsTransfer"), "T1105"),
        (r"\biex\b|invoke-expression", "Run Text as Code", ("iex ", "iex(", "|iex", "| iex", "Invoke-Expression"), "T1059.001"),
        (r"add-mppreference|set-mppreference", "Defender Exclusion", ("Add-MpPreference", "Set-MpPreference"), "T1685"),
        (r"frombase64string", "Base64", ("FromBase64String",), "T1140"))),
    "certutil": ("Certutil", ("\\certutil.exe",), (
        (r"urlcache|verifyctl", "Download", ("urlcache", "verifyctl"), "T1105"), (r"[-/]decode(?:hex)?\b", "Decode", ("-decode", "/decode"), "T1140"))),
    "bitsadmin": ("Bitsadmin", ("\\bitsadmin.exe",), ((r"/transfer|/addfile", "Download", ("/transfer", "/addfile"), "T1197"),)),
    "curl": ("Curl", ("\\curl.exe",), ((r"\s-(?:o|O)\b|--output|--remote-name", "Download to a File", (" -o ", " --output ", " --remote-name"), "T1105"),)),
    "mshta": ("Mshta", ("\\mshta.exe",), ((r"https?://|javascript:|vbscript:", "Remote or Inline Script", ("http://", "https://", "javascript:", "vbscript:"), "T1218.005"),)),
    "rundll32": ("Rundll32", ("\\rundll32.exe",), (
        (r"(?i)%temp%|%appdata%|\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\", "Library in a User Folder", _TEMP, "T1218.011"),
        (r"javascript:", "Inline Script", ("javascript:",), "T1218.011"))),
    "regsvr32": ("Regsvr32", ("\\regsvr32.exe",), (
        (r"/i:\s*https?|scrobj", "Remote Scriptlet", ("/i:http", "scrobj"), "T1218.010"),
        (r"(?i)%temp%|%appdata%|\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\", "Library in a User Folder", _TEMP, "T1218.010"))),
    "msiexec": ("Msiexec", ("\\msiexec.exe",), ((r"https?://", "Remote Package", ("http://", "https://"), "T1218.007"),)),
    "schtasks": ("Schtasks", ("\\schtasks.exe",), ((r"/create", "Scheduled Task", ("/create",), "T1053.005"),)),
    "reg": ("Reg", ("\\reg.exe",), ((r"currentversion\\run", "Run Key", ("CurrentVersion\\Run",), "T1547.001"),)),
    "vssadmin": ("Vssadmin", ("\\vssadmin.exe",), ((r"delete\s+shadows|resize\s+shadowstorage", "Shadow Copies Deleted", ("delete shadows", "resize shadowstorage"), "T1490"),)),
    "wmic": ("Wmic", ("\\wmic.exe",), ((r"shadowcopy\s+delete", "Shadow Copies Deleted", ("shadowcopy delete",), "T1490"), (r"process\s+call\s+create", "Process Created", ("process call create",), "T1047"))),
    "wbadmin": ("Wbadmin", ("\\wbadmin.exe",), ((r"delete\s+(?:catalog|systemstatebackup|backup)", "Backups Deleted", ("delete catalog", "delete systemstatebackup", "delete backup"), "T1490"),)),
    "bcdedit": ("Bcdedit", ("\\bcdedit.exe",), ((r"recoveryenabled\s+no|ignoreallfailures", "Recovery Off", ("recoveryenabled no", "ignoreallfailures"), "T1490"),)),
    "wevtutil": ("Wevtutil", ("\\wevtutil.exe",), ((r"\bcl\b|clear-log", "Log Cleared", (" cl ", "clear-log"), "T1685.005"),)),
    "net": ("Net", ("\\net.exe", "\\net1.exe"), ((r"\buser\b.*/add", "Account Added", (" /add",), "T1136.001"),)),
    "cmstp": ("Cmstp", ("\\cmstp.exe",), ((r"/s\b|/au\b|/ns\b", "Silent Profile", ("/s ", "/au ", "/ns "), "T1218.003"),)),
    "wscript": ("Script Host", ("\\wscript.exe", "\\cscript.exe"), ((r"(?i)%temp%|%appdata%|\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\", "Script in a User Folder", _TEMP, "T1059.005"),)),
}
_ALIAS = {"pwsh": "powershell", "cscript": "wscript", "net1": "net"}
_EXECUTABLE = (".exe", ".dll", ".scr", ".com", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".bat", ".cmd", ".ps1", ".msi")

# What a PowerShell script says (script block logging): (regex, how it is said, how the rule says it, ATT&CK, weight)
_BLOCK: tuple[tuple[str, str, tuple[str, ...], str, int], ...] = (
    (r"net\.webclient|invoke-webrequest|\biwr\b|downloadstring|downloaddata", "Download", ("Net.WebClient", "Invoke-WebRequest", "DownloadString", "DownloadData", "iwr "), "T1105", 1),
    (r"\biex\b|invoke-expression", "Run Text as Code", ("Invoke-Expression", "iex ", "iex(", "|iex", "| iex"), "T1059.001", 1),
    (r"reflection\.assembly|\[assembly\]::load|appdomain", "Load a Program in Memory", ("Reflection.Assembly", "[Assembly]::Load"), "T1620", 2),
    (r"virtualalloc|getdelegateforfunctionpointer|createthread", "Memory and Threads", ("VirtualAlloc", "GetDelegateForFunctionPointer", "CreateThread"), "T1055", 2),
    (r"amsiutils|amsiinitfailed|amsiscanbuffer|etweventwrite", "AMSI or ETW Patch", ("AmsiUtils", "amsiInitFailed", "AmsiScanBuffer", "EtwEventWrite"), "T1685", 3),
    (r"frombase64string", "Base64", ("FromBase64String",), "T1140", 1), (r"-bxor", "XOR", ("-bxor",), "T1140", 1),
    (r"gzipstream|deflatestream", "Decompress", ("GzipStream", "DeflateStream"), "T1140", 1),
    (r"aescryptoserviceprovider|rijndaelmanaged|aesmanaged|\.aes\]", "AES", ("AesCryptoServiceProvider", "RijndaelManaged", "AesManaged"), "T1140", 1),
    (r"add-mppreference", "Defender Exclusion", ("Add-MpPreference",), "T1685", 3))

# Command lines that anybody can see any day: a draft that matches them says so
EVERYDAY: tuple[tuple[str, str, str], ...] = (                         # (parent, image, command)
    ("explorer.exe", "WINWORD.EXE", '"WINWORD.EXE" /n "C:\\Users\\ana\\Documents\\acta.docx"'), ("explorer.exe", "EXCEL.EXE", '"EXCEL.EXE" "C:\\Users\\ana\\Documents\\gastos.xlsx"'),
    ("OUTLOOK.EXE", "WINWORD.EXE", '"WINWORD.EXE" "C:\\Users\\ana\\AppData\\Local\\Microsoft\\Windows\\INetCache\\Content.Outlook\\A1\\acta.docx"'), ("WINWORD.EXE", "splwow64.exe", "splwow64.exe 8192"),
    ("EXCEL.EXE", "splwow64.exe", "splwow64.exe 12288"), ("WINWORD.EXE", "msedge.exe", '"msedge.exe" --single-argument https://intranet.example/guia'), ("explorer.exe", "powershell.exe", '"powershell.exe"'),
    ("explorer.exe", "powershell.exe", 'powershell.exe -NoExit -Command "Set-Location C:\\proyectos"'), ("svchost.exe", "powershell.exe", 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\\IT\\inventario.ps1"'),
    ("CcmExec.exe", "powershell.exe", 'powershell.exe -NoLogo -NonInteractive -WindowStyle Hidden -File "C:\\Windows\\CCM\\SystemTemp\\a.ps1"'), ("code.exe", "powershell.exe", "powershell.exe -NoProfile -Command Get-ChildItem"),
    ("cmd.exe", "powershell.exe", "powershell -Command \"Get-Date -Format yyyyMMdd\""), ("cmd.exe", "powershell.exe", "powershell -File build.ps1 -Configuration Release"), ("explorer.exe", "cmd.exe", '"cmd.exe"'),
    ("explorer.exe", "cmd.exe", 'cmd.exe /c ""C:\\IT\\copia.bat" "'), ("cmd.exe", "robocopy.exe", "robocopy D:\\datos E:\\copia /MIR"), ("cmd.exe", "xcopy.exe", "xcopy *.txt D:\\ /Y"), ("cmd.exe", "ipconfig.exe", "ipconfig /all"),
    ("cmd.exe", "ping.exe", "ping -n 4 192.0.2.1"), ("cmd.exe", "net.exe", "net use Z: \\\\servidor\\comun"), ("cmd.exe", "net.exe", "net user ana /domain"), ("cmd.exe", "reg.exe", "reg query HKLM\\Software\\Microsoft"),
    ("cmd.exe", "schtasks.exe", "schtasks /query /fo LIST"), ("cmd.exe", "certutil.exe", "certutil -hashfile acta.pdf SHA256"), ("cmd.exe", "curl.exe", "curl https://intranet.example/estado"),
    ("svchost.exe", "rundll32.exe", "rundll32.exe C:\\Windows\\System32\\shell32.dll,Control_RunDLL timedate.cpl"), ("explorer.exe", "rundll32.exe", "rundll32.exe printui.dll,PrintUIEntry /il"),
    ("explorer.exe", "msiexec.exe", 'msiexec.exe /i "C:\\Users\\ana\\Downloads\\visor.msi"'), ("services.exe", "msiexec.exe", "msiexec.exe /V"), ("msiexec.exe", "regsvr32.exe", 'regsvr32.exe /s "C:\\Program Files\\Visor\\visor.dll"'),
    ("explorer.exe", "wscript.exe", 'wscript.exe "C:\\IT\\unidades.vbs"'), ("userinit.exe", "cscript.exe", "cscript.exe //nologo \\\\dominio.example\\netlogon\\inicio.vbs"), ("explorer.exe", "mshta.exe", 'mshta.exe "C:\\IT\\ayuda.hta"'),
    ("services.exe", "svchost.exe", "svchost.exe -k netsvcs -p"), ("cmd.exe", "vssadmin.exe", "vssadmin list shadows"), ("cmd.exe", "wmic.exe", "wmic os get caption"), ("cmd.exe", "bcdedit.exe", "bcdedit /enum"),
    ("cmd.exe", "wevtutil.exe", "wevtutil qe System /c:5 /f:text"), ("cmd.exe", "bitsadmin.exe", "bitsadmin /list"), ("cmd.exe", "python.exe", "python -m pip install requests"), ("python.exe", "git.exe", "git status"),
    ("explorer.exe", "setup.exe", '"C:\\Users\\ana\\AppData\\Local\\Temp\\visor\\setup.exe" /passive'), ("Teams.exe", "msedge.exe", '"msedge.exe" https://intranet.example'))


def _literal(value: Any) -> str:
    """The text of a step, which comes as Python wrote it (``'powershell -w hidden'``), whole or cut."""
    s = str(value or "")
    try:
        got = ast.literal_eval(s)
        return got if isinstance(got, str) else ""
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        return s.strip("'\"")


_FOLDERS = {"temp": "C:\\Users\\ana\\AppData\\Local\\Temp", "tmp": "C:\\Users\\ana\\AppData\\Local\\Temp", "appdata": "C:\\Users\\ana\\AppData\\Roaming", "localappdata": "C:\\Users\\ana\\AppData\\Local",
            "public": "C:\\Users\\Public", "programdata": "C:\\ProgramData"}


def _expanded(command: str) -> str:
    """As the logs have it: with the folders in place of ``%TEMP%``."""
    return re.sub(r"%(\w+)%", lambda m: _FOLDERS.get(m[1].lower(), m[0]), command)


_FIRST = re.compile(r"""^\s*(?:"([^"]+)"|(\S+))\s*(.*)$""", re.S)


def program_of(command: str) -> tuple[str, str, bool]:
    """(program without its folder or ``.exe``, its command, whether cmd is what starts it): ``cmd /c start "" x`` runs ``x``."""
    through = False
    for _ in range(4):
        m = _FIRST.match(command)
        if not m:
            break
        name = re.sub(r"(?i)\.(?:exe|com)$", "", re.split(r"[\\/]", (m[1] or m[2]))[-1]).lower()
        rest = m[3].strip()
        if name == "cmd":
            inner = re.search(r"(?i)(?:^|\s)/[ck]\s*(.+)$", rest, re.S)
            if not inner:
                return "cmd", command, False
            through = True
            command = inner[1].strip()
            command = command[1:].rstrip('"') if command.startswith('"') and not re.match(r'"[^"]+"\s', command) else command
        elif name == "start":
            command = re.sub(r'^""\s*|^/\w+\s+', "", rest).strip()
        else:
            return _ALIAS.get(name, name), command, through
    return "", command, through


def _host_of(script: dict[str, Any], modules: dict[str, Any], name: str) -> str:
    kind, where = str(script.get("kind") or "").lower(), f"{script.get('location')} {script.get('origin')}".lower()
    if kind == "vba" or re.search(r"\bvba|\bdde\b|macro|xlm", where):
        file = str(script.get("location") or "")[7:].split(" › ")[0] if str(script.get("location") or "").startswith("nested:") else name
        ext = file.lower().rpartition(".")[2]
        return "word" if ext.startswith(("do", "rtf")) else "excel" if ext.startswith("xl") else "powerpoint" if ext.startswith(("pp", "pot")) else next((k for k in ("word", "excel", "powerpoint") if k in modules), "office")
    first = str(script.get("location") or "").removeprefix("nested:").removeprefix("file:").split(" › ")[0].lower()
    if first.endswith((".html", ".htm", ".svg", ".xhtml", ".pdf")) or (not where.startswith("nested:") and name.lower().endswith((".html", ".htm", ".svg", ".xhtml", ".pdf"))):
        return ""                                                       # it runs in the browser or in the reader
    if ".lnk" in where.split(" › ")[-1][:200]:
        return "shortcut"
    if "hta" in kind:
        return "hta"
    if kind.startswith(("vb", "jscript")) or "wsf" in kind:
        return "wsh"
    return next((h for k, h in (("batch", "batch"), ("powershell", "powershell"), ("python", "python")) if k in kind), "")


_DOCUMENTS = ("word", "excel", "powerpoint", "office", "onenote", "shortcut", "wsh", "hta")          # what somebody opens
_LAUNCH = re.compile(r"(?i)launches$|^start-process\b|^subprocess\.")


def commands(modules: dict[str, Any], name: str) -> list[tuple[str, str]]:
    """(who starts it, command line) of everything the case would start, once each."""
    out: list[tuple[str, str]] = []
    for m in _SCRIPTS:
        for s in (modules.get(m) or {}).get("scripts") or []:
            host = _host_of(s, modules, name)
            out += [(host, _literal(x.get("value"))) for x in (s.get("resolution") or {}).get("steps") or [] if _LAUNCH.search(str(x.get("what") or ""))]
            code = str(s.get("code") or "")
            if m == "powershell" and len(code) < 9000 and re.match(r"(?i)\s*\"?(?:[a-z]:\\\S+\\)?(?:powershell|pwsh)(?:\.exe)?\"?\s", code):
                if host != "shortcut":                                      # the command line of a macro or a DDE field, which goes through cmd (a shortcut: below)
                    out.append((host if host != "powershell" else "", f"cmd /c {code}" if re.search(r"(?i)\bdde\b", f"{s.get('location')} {s.get('origin')}") else code))
    for item in (modules.get("shortcut") or {}).get("items") or []:
        out += [("shortcut", str(f.get("evidence") or "")) for f in item.get("findings") or [] if f.get("rule") == "lnk_lolbin_target"]
    return list(dict.fromkeys((h, c.strip()) for h, c in out if c.strip()))


def _match(selections: list[tuple[str, tuple[str, ...]]], event: dict[str, str]) -> bool:
    """Does an event have every selection? Only the two ways of comparing that the drafts use."""
    for field, values in selections:
        key, _, how = field.partition("|")
        got = event.get(key, "").lower()
        if not any(got.endswith(v.lower()) if how == "endswith" else v.lower() in got if how == "contains" else got == v.lower() for v in values):
            return False
    return True


def _yaml(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def _title(value: str) -> str:
    return value if re.fullmatch(r"[A-Za-z][\w (),.-]*", value) else _yaml(value)


def _sigma(case: str, key: str, title: str, about: str, category: str, selections: list[tuple[str, tuple[str, ...]]], tags: list[str], false_positives: str, o: dict[str, str]) -> str:
    out = [f"title: {_title((o['prefix'] + ' ' + title).strip())}", f"id: {uuid.uuid5(_NS, f'{case}/{key}')}", "status: experimental", f"description: {_yaml(about)}", f"author: {_yaml(o['author'])}",
           f"date: {o['date']}", "tags:", *[f"    - attack.{t.lower()}" for t in dict.fromkeys(tags)], "logsource:", f"    category: {category}", "    product: windows", "detection:"]
    names = []
    for n, (field, values) in enumerate(selections, 1):
        sel = f"selection_{n}" if len(selections) > 1 else "selection"
        names.append(sel)
        out += [f"    {sel}:", *([f"        {field}: {_yaml(values[0])}"] if len(values) == 1 else [f"        {field}:", *[f"            - {_yaml(v)}" for v in values]])]
    return "\n".join([*out, f"    condition: {'all of selection_*' if len(names) > 1 else names[0]}", "falsepositives:", f"    - {_yaml(false_positives)}", f"level: {o['level']}", ""])


def sigma(case: str, modules: dict[str, Any], name: str, o: dict[str, str], rules: frozenset[str] = frozenset()) -> list[dict[str, Any]]:
    drafts: dict[str, dict[str, Any]] = {}

    def add(key: str, title: str, about: str, category: str, selections: list[tuple[str, tuple[str, ...]]], tags: list[str], fp: str, weight: int, source: str, event: dict[str, str] | None) -> None:
        if key in drafts:
            return
        tried = [event] if event else []
        drafts[key] = {"kind": "sigma", "key": key, "title": title, "about": about, "rule": _sigma(case, key, title, about, category, selections, tags, fp, o), "from": source, "weight": weight,
                       "case": all(_match(selections, e) for e in tried) if tried else None,
                       "everyday": sum(_match(selections, {"ParentImage": f"C:\\Windows\\{p}", "Image": f"C:\\Windows\\{i}", "CommandLine": c}) for p, i, c in EVERYDAY) if category == "process_creation" else None}

    for host, command in commands(modules, name):
        program, command, through = program_of(command)
        who, parents = _HOSTS.get(host, ("", ())) if host not in ("powershell", "python") else ("", ())
        through = through and host != "batch"                           # a batch file is already cmd
        parent = f"C:\\Windows{parents[0]}" if parents else ""
        if program in _PROGRAMS:
            said, images, features = _PROGRAMS[program]
            has = [f for f in features if re.search(f[0], f" {command} ", re.I)][:4]
            if not has or (program == "powershell" and len(has) < 2 and host in ("", "batch", "shortcut", "powershell", "python")):
                continue                                                # one switch alone, from anywhere, is everybody's
            selections = ([("ParentImage|endswith", parents)] if parents else []) + [("Image|endswith", ("\\cmd.exe",) if through else images)]
            selections += ([("CommandLine|contains", tuple(i.strip("\\").removesuffix(".exe") for i in images))] if through else []) + [("CommandLine|contains", f[2]) for f in has]
            what = ", ".join(f[1] for f in has)
            title = f"{f'{who} Starts ' if parents else ''}{said}{' Through Cmd' if through else ''} ({what})"
            add(f"run/{host}/{program}/{through}/{what}", title, f"{said} with the switches of a technique ({what.lower()})" + (f", started by {who}" if parents else "") + (" through cmd." if through else "."),
                "process_creation", selections, [f[3] for f in has] + (["T1204.002"] if host in _DOCUMENTS else []), "Administration scripts and software deployment",
                30 + 5 * len(has) + (10 if parents else 0), "a command the case runs", {"ParentImage": parent, "Image": "C:\\Windows\\cmd.exe" if through else f"C:\\Windows{images[0]}", "CommandLine": f" {program} {_expanded(command)} "})
        elif re.search(r"(?i)%(?:temp|tmp|appdata|localappdata|public|programdata)%|\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\", command) and host in _DOCUMENTS and host != "shortcut" and not through:
            add(f"user-folder/{host}", f"{who} Starts a Program from a User Folder", f"{who} starts a program that is in a folder where any user can write.", "process_creation",
                [("ParentImage|endswith", parents), ("Image|contains", _TEMP), ("Image|endswith", (".exe", ".com", ".scr"))], ["T1204.002", "T1105"], "Add-ins and installers that a document or a script starts", 32,
                "a program the case starts", {"ParentImage": parent, "Image": "C:\\Users\\ana\\AppData\\Local\\Temp\\visor.exe", "CommandLine": ""})

    for m in _SCRIPTS:
        for s in (modules.get(m) or {}).get("scripts") or []:
            host = _host_of(s, modules, name)
            who, parents = _HOSTS.get(host, ("", ()))
            r = s.get("resolution") or {}
            for d in r.get("downloads") or []:
                ext = "." + str(d.get("saved_to") or "").lower().rpartition(".")[2]
                if parents and ext in _EXECUTABLE:
                    add(f"drop/{host}", f"{who} Writes a Program or Script in a User Folder", f"{who} leaves a program or a script in a folder where any user can write.", "file_event",
                        [("Image|endswith", parents), ("TargetFilename|contains", _TEMP), ("TargetFilename|endswith", _EXECUTABLE)], ["T1105"], "Installers and add-ins that update themselves", 26,
                        "a file the case downloads", {"Image": f"C:\\Windows{parents[0]}", "TargetFilename": f"C:\\Users\\ana\\AppData\\Local\\Temp\\visor{ext}"})
                if host in ("hta", "wsh"):                                # (Office connects by itself every day: it would be noise)
                    add(f"net/{host}", f"{who} Connects to the Internet", f"{who} opens a connection: a script that somebody opened talks to another computer.", "network_connection",
                        [("Image|endswith", parents), ("Initiated", ("true",))], ["T1105"], "Scripts of the organisation that connect to its own services", 12, "an address the case connects to",
                        {"Image": f"C:\\Windows{parents[0]}", "Initiated": "true"})
            for x in r.get("steps") or []:
                if parents and re.search(r"(?i)regwrite|set-itemproperty|new-itemproperty|winreg", str(x.get("what") or "")) and re.search(r"(?i)currentversion\\+run", str(x.get("value") or "")):
                    add(f"run-key/{host}", f"{who} Writes a Run Key", f"{who} makes something start with Windows.", "registry_set",
                        [("Image|endswith", parents), ("TargetObject|contains", ("\\CurrentVersion\\Run",))], ["T1547.001"], "Installers and configuration scripts", 28, "a registry value the case writes",
                        {"Image": f"C:\\Windows{parents[0]}", "TargetObject": "HKU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\Visor"})
            if m == "powershell":
                code = str(s.get("code") or "")
                has = [b for b in _BLOCK if re.search(b[0], code, re.I)]
                if sum(b[4] for b in has) >= 3 and len(has) >= 2 or any(b[4] == 3 for b in has):
                    top = sorted(has, key=lambda b: -b[4])[:3]
                    what = ", ".join(b[1] for b in top)
                    add(f"block/{'+'.join(b[1] for b in top)}", f"PowerShell Script ({what})", f"A PowerShell script with these parts together: {what.lower()}. It needs script block logging (event 4104).", "ps_script",
                        [("ScriptBlockText|contains", b[2]) for b in top], [b[3] for b in top], "Administration scripts and security tools", 20 + sum(b[4] for b in top), "a PowerShell script of the case",
                        {"ScriptBlockText": code})
    if any(x.endswith("clickfix") for x in rules):
        add("clickfix", "Command Pasted in the Run Dialog", "What somebody writes in the Run dialog (Windows + R) stays in this key: here, a command that runs or downloads something.", "registry_set",
            [("TargetObject|contains", ("\\Explorer\\RunMRU\\",)), ("Details|contains", ("powershell", "mshta", "http://", "https://", "curl", "msiexec", "certutil", "rundll32", "cmd /c", "cmd.exe /c", "wscript"))],
            ["T1204.004"], "Administrators that start tools from the Run dialog", 45, "the page asks to paste a command", None)
    return sorted((d for d in drafts.values() if d["case"] is not False), key=lambda d: -d["weight"])[:MAX_SIGMA]


# --- YARA: what a kind of file has inside ----------------------------------------------------------
# (id, how the rule says it, how it is said in the title, weight). Text looks for it in ASCII and UTF-16, without case.
_C = tuple[str, str, str, int]
_PAGE: tuple[_C, ...] = (
    ("blob", "new Blob(", "Builds a File", 3), ("objurl", "createObjectURL", "Builds a File", 2), ("msblob", "msSaveOrOpenBlob", "Builds a File", 3), ("atob", "atob(", "Decodes Base64", 2),
    ("fromchar", "String.fromCharCode", "Hides Text", 1), ("unescape", "unescape(", "Hides Text", 1), ("eval", "eval(", "Runs Text as Code", 1),
    ("location", "location.href", "Sends the Reader Elsewhere", 1), ("password", "type=\"password\"", "Asks for a Password", 3), ("password2", "type='password'", "Asks for a Password", 3),
    ("nomenu", "oncontextmenu=\"return false", "Stops Whoever Looks Inside", 3), ("nomenu2", "addEventListener(\"contextmenu", "Stops Whoever Looks Inside", 3), ("nomenu3", "addEventListener('contextmenu", "Stops Whoever Looks Inside", 3),
    ("devtools", "devtools", "Stops Whoever Looks Inside", 2), ("debugger", "debugger;", "Stops Whoever Looks Inside", 2), ("ipapi", "ipapi.co", "Asks Where the Reader Is", 3), ("ipify", "api.ipify.org", "Asks Where the Reader Is", 3),
    ("ipinfo", "ipinfo.io", "Asks Where the Reader Is", 3), ("ipapi2", "ip-api.com", "Asks Where the Reader Is", 3), ("telegram", "api.telegram.org", "Sends Data to Telegram", 4), ("exfil", "XMLHttpRequest", "Sends Data", 1), ("fetch", "fetch(", "Sends Data", 1),
    ("clipboard", "navigator.clipboard.writeText", "Fills the Clipboard", 2), ("copy", "execCommand('copy", "Fills the Clipboard", 2), ("copy2", "execCommand(\"copy", "Fills the Clipboard", 2),
    ("winr", "Win+R", "Tells the Reader to Open Run", 4), ("winr2", "Windows + R", "Tells the Reader to Open Run", 4), ("winr3", "Win + R", "Tells the Reader to Open Run", 4), ("ctrlv", "Ctrl + V", "Tells the Reader to Open Run", 2),
    ("ctrlv2", "Ctrl+V", "Tells the Reader to Open Run", 2), ("write", "document.write(", "Writes the Page from Text", 2), ("mshta", "mshta", "Names a System Program", 2),
    ("powershell", "powershell", "Names a System Program", 2), ("activex", "ActiveXObject", "Uses ActiveX", 2), ("shell", "WScript.Shell", "Runs Programs", 3))
_SCRIPT: tuple[_C, ...] = (
    ("wsh", "WScript.Shell", "Runs Programs", 2), ("stream", "ADODB.Stream", "Writes Files", 3), ("savetofile", "SaveToFile", "Writes Files", 3), ("http", "MSXML2.XMLHTTP", "Downloads", 3),
    ("http2", "MSXML2.ServerXMLHTTP", "Downloads", 3), ("http3", "WinHttp.WinHttpRequest", "Downloads", 3), ("regwrite", "RegWrite", "Writes the Registry", 2),
    ("runkey", "CurrentVersion\\Run", "Stays on the Computer", 2), ("ps", "powershell", "Runs PowerShell", 2), ("hidden", "-w hidden", "Runs PowerShell", 2), ("dls", "DownloadString", "Downloads", 3),
    ("dlf", "DownloadFile", "Downloads", 3), ("webclient", "Net.WebClient", "Downloads", 2), ("iwr", "Invoke-WebRequest", "Downloads", 2), ("iex", "Invoke-Expression", "Runs Text as Code", 2), ("b64", "FromBase64String", "Decodes Base64", 2),
    ("asm", "Reflection.Assembly", "Loads a Program in Memory", 3), ("valloc", "VirtualAlloc", "Loads Code in Memory", 3), ("amsi", "AmsiUtils", "Turns AMSI Off", 4), ("bxor", "-bxor", "Decodes with XOR", 2), ("gzip", "GzipStream", "Decompresses", 2),
    ("certutil", "certutil", "Downloads", 2), ("urlcache", "urlcache", "Downloads", 3), ("bits", "bitsadmin", "Downloads", 3), ("shadow", "delete shadows", "Deletes Shadow Copies", 4), ("schtasks", "schtasks", "Schedules Tasks", 2),
    ("fromchar", "String.fromCharCode", "Hides Text", 1), ("chr", "Chr(", "Hides Text", 1), ("execute", "Execute(", "Runs Text as Code", 1), ("eval", "eval(", "Runs Text as Code", 1), ("wmi", "winmgmts:", "Uses WMI", 2), ("exec", "exec(", "Runs Text as Code", 1),
    ("pyb64", "b64decode", "Decodes Base64", 2), ("ctypes", "ctypes.windll", "Loads Code in Memory", 3), ("subprocess", "subprocess", "Runs Programs", 1), ("urlopen", "urlopen(", "Downloads", 2), ("marshal", "marshal.loads", "Runs Text as Code", 3))
_MACRO: tuple[_C, ...] = (
    ("autoopen", "AutoOpen", "Starts by Itself", 2), ("docopen", "Document_Open", "Starts by Itself", 2), ("wbopen", "Workbook_Open", "Starts by Itself", 2), ("urlmon", "URLDownloadToFile", "Downloads", 4), ("wsh", "WScript.Shell", "Runs Programs", 3),
    ("shell", "Shell(", "Runs Programs", 2), ("http", "MSXML2.XMLHTTP", "Downloads", 3), ("stream", "ADODB.Stream", "Writes Files", 3), ("ps", "powershell", "Runs PowerShell", 3), 
    ("callby", "CallByName", "Hides Calls", 2), ("docvar", "ActiveDocument.Variables", "Keeps Data in the Document", 3), ("chr", "Chr(", "Hides Text", 1), ("valloc", "VirtualAlloc", "Loads Code in Memory", 4), ("winmgmts", "winmgmts:", "Uses WMI", 2))
_RTF: tuple[_C, ...] = (
    ("objdata", "\\objdata", "Embedded Object", 2), ("objupdate", "\\objupdate", "Loads It by Itself", 3), ("equation", "Equation.3", "Equation Editor", 4), ("equationhex", "4571756174696f6e2e33", "Equation Editor", 4),
    ("oleclsid", "02ce020000000000c000000000000046", "Equation Editor", 4), ("ole2link", "4f4c45324c696e6b", "Link to a Remote File", 4), ("package", "5061636b616765", "Embedded Program", 2), ("template", "\\*\\template", "Remote Template", 2),
    ("objocx", "\\objocx", "Embedded Control", 2), ("d0cf", "d0cf11e0a1b11ae1", "Embedded Object", 2))
_PDF: tuple[_C, ...] = (
    ("openaction", "/OpenAction", "Starts by Itself", 2), ("js", "/JavaScript", "JavaScript", 2), ("launch", "/Launch", "Starts a Program", 4), ("embedded", "/EmbeddedFile", "Carries a File", 2), ("export", "exportDataObject", "Opens the File It Carries", 4),
    ("submit", "/SubmitForm", "Sends Data", 2), ("launchurl", "app.launchURL", "Opens an Address", 3), ("collab", "Collab.collectEmailInfo", "Attacks the Reader", 4), ("geticon", "Collab.getIcon", "Attacks the Reader", 4), ("printf", "util.printf", "Attacks the Reader", 3), ("aa", "/AA", "Starts by Itself", 1))
_PE: tuple[_C, ...] = (
    ("wpm", "WriteProcessMemory", "Injects Code", 3), ("vaex", "VirtualAllocEx", "Injects Code", 3), ("crt", "CreateRemoteThread", "Injects Code", 3), ("stc", "SetThreadContext", "Injects Code", 3), ("unmap", "NtUnmapViewOfSection", "Injects Code", 4),
    ("apc", "QueueUserAPC", "Injects Code", 3), ("hook", "SetWindowsHookEx", "Reads the Keyboard", 2), ("keys", "GetAsyncKeyState", "Reads the Keyboard", 2), ("runkey", "CurrentVersion\\Run", "Stays on the Computer", 2), ("urlmon", "URLDownloadToFile", "Downloads", 2),
    ("inet", "InternetOpenUrl", "Downloads", 2), ("logins", "Login Data", "Takes Passwords", 3), ("cookies", "\\Cookies", "Takes Passwords", 2), ("wallet", "wallet.dat", "Takes Passwords", 4), ("vault", "CryptUnprotectData", "Takes Passwords", 2),
    ("shadow", "delete shadows", "Deletes Shadow Copies", 5), ("ps", "powershell", "Runs PowerShell", 1), ("amsi", "AmsiScanBuffer", "Turns AMSI Off", 3), ("schtasks", "schtasks", "Schedules Tasks", 2), )
_LNK: tuple[_C, ...] = (
    ("ps", "powershell", "Runs PowerShell", 3), ("hidden", "-w hidden", "Runs PowerShell", 3), ("mshta", "mshta", "Runs mshta", 3), ("curl", "curl", "Downloads", 2), ("http", "http", "Downloads", 1),
    ("iwr", "iwr", "Downloads", 2), ("iex", "iex", "Runs Text as Code", 2), ("rundll", "rundll32", "Runs a Library", 3), ("wscript", "wscript", "Runs a Script", 3), ("certutil", "certutil", "Downloads", 3), ("bits", "bitsadmin", "Downloads", 3))

# kind → (how it is called, constructs, header as YARA says it, header as bytes, biggest usual size in KB, extensions of the clean files)
_KINDS: dict[str, tuple[str, tuple[_C, ...], str, bytes, int, tuple[str, ...]]] = {
    "page": ("HTML Page", _PAGE, "", b"", 2048, (".html", ".htm", ".js", ".svg")),
    "script": ("Script", _SCRIPT, "", b"", 2048, (".js", ".vbs", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".wsf", ".sh")),
    "macro": ("Office Macro", _MACRO, "", b"", 2048, (".bas", ".vbs", ".vb", ".cls", ".py")),
    "rtf": ("RTF Document", _RTF, "uint32be(0) == 0x7b5c7274", b"{\\rt", 8192, (".rtf",)),
    "pdf": ("PDF Document", _PDF, "uint32be(0) == 0x25504446", b"%PDF", 8192, (".pdf",)),
    "pe": ("Windows Program", _PE, "uint16(0) == 0x5a4d", b"MZ", 16384, (".exe", ".dll", ".pyd")),
    "lnk": ("Shortcut", _LNK, "uint32(0) == 0x0000004c", b"L\x00\x00\x00", 1024, (".lnk",)),
}
_MIN_WEIGHT = 6


def _has(data: bytes, text: str) -> bool:
    low = text.lower()
    return low.encode() in data or low.encode("utf-16-le") in data


def _files(paths: CasePaths, modules: dict[str, Any], manifest: dict[str, Any]) -> list[tuple[str, str, Path]]:
    """(how it is called, kind, path) of the files of the case worth a rule: the case's own, what it carries and its macros, extracted."""
    orig = manifest.get("original") or {}
    out: list[tuple[str, str]] = [(str(orig.get("filename") or ""), str(orig.get("stored_path") or ""))]

    def walk(nodes: Any, chain: str) -> None:
        for n in nodes if isinstance(nodes, list) else []:
            called = f"{chain}{n.get('filename')}"
            if n.get("stored_path"):
                out.append((called, str(n["stored_path"])))
            walk(n.get("children"), f"{called} › ")
    walk((modules.get("nested") or {}).get("tree"), "")
    found = [(name, "", rel) for name, rel in out]
    found += [(f"the macros of {str(s.get('location') or '').removeprefix('nested:').split(' › ')[0] if str(s.get('location') or '').startswith('nested:') else orig.get('filename')}", "macro", str(s.get("code_file") or ""))
              for s in (modules.get("vbscript") or {}).get("scripts") or [] if s.get("kind") == "vba"]
    root, got = paths.root.resolve(), []
    for name, kind, rel in found:
        p = (root / rel).resolve()
        if rel and p.is_relative_to(root) and p.is_file() and p.stat().st_size <= 32 * 1024 * 1024:
            got.append((name, kind, p))
    return got


def _kind(name: str, data: bytes) -> str:
    for k, (_c, _t, _y, magic, _s, _e) in _KINDS.items():
        if magic and data.startswith(magic):
            return k
    ext = "." + name.lower().rpartition(".")[2]
    head = data[:4096].lower()
    if ext in (".html", ".htm", ".xhtml", ".svg", ".shtml") or b"<html" in head or b"<!doctype html" in head:
        return "page"
    return "script" if ext in (".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta", ".ps1", ".psm1", ".bat", ".cmd", ".py", ".sh", ".sct") else ""


def _ident(text: str) -> str:
    return re.sub(r"\W+", "_", text).strip("_")


def yara(paths: CasePaths, modules: dict[str, Any], manifest: dict[str, Any], o: dict[str, str]) -> list[dict[str, Any]]:
    drafts: dict[str, dict[str, Any]] = {}
    for name, kind, path in _files(paths, modules, manifest):
        data = path.read_bytes()
        kind = kind or _kind(name, data)
        if not kind:
            continue
        called, table, header, magic, kb, _ext = _KINDS[kind]
        if magic and not data.startswith(magic):
            continue
        low = data.lower()
        groups: dict[str, list[_C]] = {}                                 # what it does → the constructs of this file that say so
        for c in table:
            if c[2] and _has(low, c[1]):
                groups.setdefault(c[2], []).append(c)
        score = {g: max(c[3] for c in cs) + min(2, len(cs) - 1) for g, cs in groups.items()}
        top = sorted(groups, key=lambda g: -score[g])[:4]
        if sum(score[g] for g in top) < _MIN_WEIGHT or (len(top) < 2 and len(groups[top[0]]) < 2):
            continue
        key = f"yara/{kind}/{'+'.join(sorted(top))}"
        if key in drafts:
            continue
        strings, wants = [], []
        for g in top:                                                    # every way of doing it that the table knows, not only the one of this file
            var = _ident(g).lower()
            ways = [c for c in table if c[2] == g]
            strings += [f'        ${var}_{n} = "{c[1].replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}" ascii wide nocase' for n, c in enumerate(ways, 1)]
            wants.append(f"        {2 if len(groups[g]) > 2 or len(top) == 1 else 'any'} of (${var}_*)")
        title = f"{called} ({', '.join(top)})"
        size = max(kb, 2 ** (len(data) // 1024).bit_length())
        conditions = [*([f"        {header}"] if header else []), f"        filesize < {size // 1024}MB", *wants]
        rule = "\n".join([f"rule {_ident(f'{o['prefix']} {called} {' '.join(top[:3])}')}", "{", "    meta:", f'        description = "{title}"', f'        author = "{_quoted(o["author"])}"', f'        date = "{o["date"]}"',
                          '        status = "draft"', "    strings:", *strings, "    condition:", " and\n".join(conditions), "}", ""])
        drafts[key] = {"kind": "yara", "key": key, "title": title, "about": "Looks for the macro once extracted, not for the document itself." if kind == "macro" else "", "rule": rule, "from": name,
                       "weight": sum(score[g] for g in top), "file": str(path), "ext": list(_KINDS[kind][5])}
    return sorted(drafts.values(), key=lambda d: -d["weight"])[:MAX_YARA]


def _quoted(s: str) -> str:
    return re.sub(r"[\\\"\x00-\x1f]", "", s)


def options(author: str, settings: dict[str, str]) -> dict[str, str]:
    return {"author": re.sub(r"[\x00-\x1f]+", " ", author).strip()[:80] or "DocuTraceX user", "prefix": settings["prefix"], "level": settings["level"], "date": datetime.now().astimezone().date().isoformat()}


def build(analysis_id: str, manifest: dict[str, Any], author: str, settings: dict[str, str]) -> dict[str, Any]:
    """The drafts of a case, tried: ``{drafts, everyday, clean, problem}``."""
    from . import marks as marks_service
    from . import rulecheck
    paths = CasePaths(analysis_id)
    ran = (read_json(paths.summary) or {}).get("modules_run") or []
    modules = {m: read_json(paths.subresult(m)) or {} for m in ran if m in {*_SCRIPTS, "nested", "shortcut", "word", "excel", "powerpoint", "onenote"}}
    o = options(author, settings)
    found = marks_service.apply(marks_service.case_findings(paths), marks_service.read_marks(paths))["findings"]
    seen = frozenset(str(f.get("rule") or "") for f in found if not f.get("silenced") and (f.get("mark") or {}).get("state") != "false_positive")
    drafts = sigma(analysis_id, modules, str((manifest.get("original") or {}).get("filename") or ""), o, seen) + yara(paths, modules, manifest, o)
    got = rulecheck.run(drafts, paths.root) if drafts else {}
    results = got.get("results") or [{} for _ in drafts]
    out = []
    for d, r in zip(drafts, results, strict=False):
        d = {k: v for k, v in d.items() if k not in ("file", "ext", "weight")}
        out.append({**d, **{k: r[k] for k in ("cql", "cql_error", "error", "matches", "clean", "clean_hits", "clean_names") if k in r}})
    return {"drafts": out, "everyday": len(EVERYDAY), "problem": got.get("problem", ""), "options": o}
