"""Extensions and packages for developers: VS Code (.vsix), browsers (.crx, .xpi and unpacked ones), npm and PyPI.

They are archives with a manifest, and what matters is in it: **what runs by itself** (an npm install script, a ``setup.py``, a
``.pth`` file, an extension that starts with the editor), **what it is allowed to do** (the permissions of a browser extension)
and **where it takes code from** (dependencies or updates outside the official store). The files themselves are analysed as
children, like those of any archive; this module reads the manifest and looks at the files that run by themselves.

Static, like everything here: nothing is installed or run."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import re
import struct
from pathlib import Path, PurePosixPath
from typing import Any

_READ = 4 * 1024 * 1024
_MAX_CODE = 60                       # files that run by themselves looked at per package

# --- permissions of a browser extension, in plain words -----------------------------------
PERMISSIONS = {
    "debugger": ("high", "control of the browser through its debugger: reads and changes everything, passwords included"),
    "nativeMessaging": ("medium", "talks to a program installed on the computer"),
    "proxy": ("medium", "sends the browsing through another server"),
    "webRequestBlocking": ("medium", "changes or blocks the requests of the pages"),
    "declarativeNetRequestWithHostAccess": ("low", "changes or blocks the requests of the pages"),
    "webRequest": ("low", "sees every request of the pages it has access to"),
    "cookies": ("medium", "reads the cookies: an open session can be taken with them"),
    "management": ("medium", "sees, turns off and removes other extensions"),
    "history": ("low", "reads the browsing history"),
    "browsingData": ("low", "deletes browsing data"),
    "clipboardRead": ("medium", "reads the clipboard"),
    "desktopCapture": ("medium", "captures the screen"),
    "tabCapture": ("medium", "captures what a tab shows"),
    "pageCapture": ("low", "saves pages whole"),
    "privacy": ("medium", "changes the browser's privacy settings"),
    "contentSettings": ("low", "changes what the sites are allowed to do"),
    "scripting": ("low", "puts code in the pages it has access to"),
    "userScripts": ("medium", "runs scripts that are not part of the extension"),
    "downloads": ("low", "downloads and opens files"),
    "tabs": ("low", "sees the address and the title of the tabs"),
    "identity": ("low", "asks for the account's sign-in tokens"),
    "geolocation": ("low", "reads the position"),
    "enterprise.deviceAttributes": ("medium", "reads data of the company's computer"),
}
_EVERYWHERE = re.compile(r"^(?:<all_urls>|\*://\*/\*?|https?://\*/\*?|\*://\*\.?/\*?|file:///\*)$")
_STORES = re.compile(r"(?i)^https?://(?:clients2\.google\.com|clients2\.googleusercontent\.com|edge\.microsoft\.com|extension-updates\.opera\.com|addons\.mozilla\.org|versioncheck\.addons\.mozilla\.org)/")

# --- what a file that runs by itself does ---------------------------------------------------
_DOES: list[tuple[str, str, str]] = [
    ("process", "runs programs", r"child_process|\bexecSync\b|\bspawn(?:Sync)?\s*\(|\bsubprocess\b|os\.(?:system|popen|exec[lv]|spawn)|Popen\(|vscode\.Task|createTerminal|ShellExecute|Command::new\(|\bOpen3\b|proc_open|shell_exec|\bexec\.Command(?:Context)?\(|syscall\.(?:Exec|StartProcess)\(|\bProcess\.Start\(|new\s+ProcessStartInfo\b|(?i:\b(?:powershell|pwsh)(?:\.exe)?\s+[-/\"'])"),
    ("network", "connects to the internet", r"\bfetch\s*\(|https?\.(?:get|request)\s*\(|\baxios\b|XMLHttpRequest|\bWebSocket\b|urllib\.request|urlopen\(|\brequests\.(?:get|post)|http\.client|\bsocket\.(?:socket|create_connection)|\bgot\s*\(|net\.connect|\bhttpx\.|\baiohttp\b|reqwest::|TcpStream::connect|\bureq::|Net::HTTP|curl_exec|file_get_contents\(\s*[\"']https?:|\bhttp\.(?:Get|Post|NewRequest)\(|\bnet\.Dial\w*\(|new\s+(?:WebClient|HttpClient)\b|URLDownloadToFile|(?i:\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString|DownloadFile)\b)"),
    ("dynamic", "runs text as code", r"\beval\s*\(|new\s+Function\s*\(|\bFunction\s*\(\s*[\"'`]|(?<![.\w])exec\s*\(\s*(?!\w+Sync)(?:compile|base64|zlib|bytes|codecs|__import__|marshal|\w+\.decode|\"|')|vm\.run\w*\(|marshal\.loads"),
    ("decode", "decodes hidden data", r"\batob\s*\(|Buffer\.from\([^)]{1,200}[\"'](?:base64|hex)[\"']|b64decode|b85decode|bytes\.fromhex|a2b_hex|zlib\.decompress|codecs\.decode|(?:Std|URL|RawStd|RawURL)Encoding\.DecodeString|\bhex\.DecodeString|FromBase64String|createDecipheriv|eval\s*\([^;\n]{0,400}fromCharCode|[\[(]\s{0,20}(?:\d{1,3}\s{0,3},\s{0,20}){300}"),
    ("secrets", "reads credentials", r"\.npmrc|\.pypirc|\.aws[/\\]|\.ssh[/\\]|id_rsa|\.git-credentials|\.docker[/\\]config|\.kube[/\\]config|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET|Login Data|Local State|"
     r"Local Storage[/\\]leveldb|wallet\.dat|MetaMask|nkbihfbeogaeaoehlefnkodbefgpgknn|169\.254\.169\.254|JSON\.stringify\(\s*process\.env|trufflehog"),
    ("obfuscated", "is obfuscated", r"\b_0x[0-9a-f]{4,6}\b[\s\S]{0,4000}\b_0x[0-9a-f]{4,6}\b[\s\S]{0,4000}\b_0x[0-9a-f]{4,6}\b"),
]
_DOES += [
    ("runtime", "downloads another interpreter to run its code", r"oven-sh/bun/releases|bun\.sh/install|bun-(?:linux|darwin|windows)-(?:x64|aarch64)"),
    ("chain", "asks a blockchain what to do", r"api\.trongrid\.io|aptoslabs\.com/v1|bsc-dataseed|eth_getTransactionByHash|\beth_call\b|getSignaturesForAddress"),
]
_DOES_RE = [(k, said, re.compile(rx)) for k, said, rx in _DOES]
_SAID = {k: said for k, said, _rx in _DOES}
_INLINE_BAD = re.compile(r"(?i)\b(?:curl|wget|iwr|irm|invoke-webrequest)\b[^|;&]{0,300}[|;&]+\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bnode\s+(?:-e|--eval)\b|\bpython3?\s+-c\b|\bpowershell|\bmshta\b|\bcertutil\b|"
                         r"\biex\b|base64\s+(?:-d|--decode)|\bbitsadmin\b|\b(?:curl|wget)\b[^\n]{0,200}https?://")
# install scripts that thousands of packages have
_INLINE_USUAL = re.compile(r"(?i)^\s*(?:(?:npx?|yarn|pnpm)\s+(?:run\s+)?)?(?:node-gyp(?:-build)?(?:\s+rebuild)?|prebuild-install(?:\s[^&|;]*)?(?:\|\|\s*(?:node-gyp rebuild|npm run \w+))?|husky(?:\s+install)?|"
                           r"opencollective(?:-postinstall)?(?:\s*\|\|\s*(?:true|exit 0))?|patch-package|is-ci|echo\s[^&|;]*|tsc(?:\s[^&|;]*)?|npm run build|lerna\s[^&|;]*|ngcc|electron-builder install-app-deps)\s*$")
# Characters that are not seen: variation selectors, tags, private use, zero width
_INVISIBLE = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef\U000e0000-\U000e007f\ue000-\uf8ff\u200b-\u200f\u2060-\u2064\u3164\uffa0]{24,}")
# node -e "try{require('./postinstall')}catch(e){}": only another way of calling the file
_ONLY_REQUIRES = re.compile(r"""^\s*node\s+(?:-e|--eval)\s+["']\s*(?:try\s*\{\s*)?require\(\s*\\?['"]([\w@./\\-]+?)\\?['"]\s*\)\s*;?\s*(?:\}\s*catch\s*(?:\(\w*\))?\s*\{\s*\}\s*)?;?["']\s*$""")
_COMMON_COMMANDS = {"node", "npm", "npx", "yarn", "pnpm", "git", "python", "python3", "pip", "pip3", "ssh", "sudo", "ls", "cd", "cat", "curl", "wget", "docker", "bash", "sh", "code", "gh"}


def _f(rule: str, severity: str, detail: str, where: str, evidence: str = "", attack: str = "") -> dict[str, Any]:
    if attack:
        detail += f" ({attack})"
    return {"tool": "devpkg", "rule": rule, "severity": severity, "detail": detail, "location": where, "evidence": evidence[:1500], "attack": attack}


def _norm(name: str) -> str:
    return re.sub(r"^(?:\./|/)+", "", re.sub(r"/{2,}", "/", str(name).replace("\\", "/")))


class _Files:
    """The entries of the archive: their text by name, read when asked."""

    def __init__(self, entries: list[tuple[str, str | None]]) -> None:
        self.at = {_norm(n): f for n, f in entries if f}
        self.lower = {n.lower(): n for n in self.at}

    def bytes(self, name: str) -> bytes:
        f = self.at.get(name) or self.at.get(self.lower.get(name.lower(), ""))
        if not f:
            return b""
        try:
            with open(f, "rb") as fh:
                return fh.read(_READ)
        except OSError:
            return b""

    def text(self, name: str) -> str:
        return self.bytes(name).decode("utf-8-sig", "replace")

    def json(self, name: str) -> dict[str, Any]:
        t = self.text(name)
        for attempt in (t, re.sub(r"(?m)^\s*//.*$", "", t)):             # a browser accepts comments in manifest.json
            try:
                got = json.loads(attempt)
                return got if isinstance(got, dict) else {}
            except (ValueError, RecursionError):
                continue
        return {}

    def find(self, ref: str, base: str) -> str:
        """The entry a manifest refers to (``./out/main`` → ``extension/out/main.js``)."""
        ref = _norm(re.sub(r"[?#].*$", "", str(ref or "")).strip())
        if not ref:
            return ""
        ref = str(PurePosixPath(base) / ref) if base else ref
        for cand in (ref, *(f"{ref}{e}" for e in (".js", ".cjs", ".mjs", ".json", "/index.js")), f"{ref}.py", f"{ref}/__init__.py"):
            if cand.lower() in self.lower:
                return self.lower[cand.lower()]
        return ""


# --- the code that runs by itself -----------------------------------------------------------
def look(text: str) -> tuple[list[str], str]:
    """What a source file does, from ``_DOES``, and an extract of the first of each."""
    does, seen = [], []
    for k, _said, rx in _DOES_RE:
        m = rx.search(text)
        if m:
            does.append(k)
            seen.append(re.sub(r"\s+", " ", text[max(0, m.start() - 30):m.start() + 110]).strip()[:140])
    if _INVISIBLE.search(text):
        does.append("invisible")
        seen.append("a run of characters that are not seen")
    return does, " | ".join(seen)


def _judge(does: list[str]) -> str:
    """Severity of a file that runs by itself."""
    d = set(does)
    if "invisible" in d or ({"dynamic", "decode"} <= d and d & {"network", "process", "obfuscated"}) or ({"secrets", "network"} <= d) or ("obfuscated" in d and d & {"network", "process", "dynamic"}) \
            or {"chain", "dynamic"} <= d or {"runtime", "process"} <= d:
        return "high"
    return "medium" if {"network", "process"} <= d or {"dynamic", "decode"} <= d else "low" if d & {"process", "network", "dynamic", "obfuscated"} else "info"


def _say(does: list[str]) -> str:
    said = [_SAID.get(k, "hides code in characters that are not seen") for k in does]
    return ", ".join(said) if said else "nothing that stands out"


def _autorun(res: dict[str, Any], files: _Files, name: str, when: str, where: str, rule: str, attack: str, worst: str = "high") -> None:
    """A file that runs by itself: what it does, as an entry of the package and a finding when it deserves one."""
    if not name or len(res["autorun"]) >= _MAX_CODE or any(a["file"] == name for a in res["autorun"]):
        return
    does, seen = look(files.text(name))
    if res["kind"] == "npm" and res["name"] == "bun" and "runtime" in does:                       # Bun itself, which brings its own program
        does.remove("runtime")
    sev = _judge(does)
    if worst == "hidden" and not {"obfuscated", "invisible", "runtime"} & set(does):          # a workflow reads its own token and connects: that is its job
        sev = "info"
    if sev == "medium" and worst != "high":                               # a whole program (an extension) connects and runs things: that is what it is for
        sev = "info"
    res["autorun"].append({"file": name, "when": when, "does": does, "said": _say(does), "severity": sev})
    if sev in ("high", "medium"):
        res["findings"].append(_f(rule, sev, f"{name} runs by itself ({when}) and {_say(does)}", where, seen, attack))


# --- npm ----------------------------------------------------------------------------------------
def _npm(files: _Files, manifest: str, where: str) -> dict[str, Any]:
    p = files.json(manifest)
    base = str(PurePosixPath(manifest).parent)
    base = "" if base == "." else base
    res = _new("npm", "npm package", p.get("name"), p.get("version"), _person(p.get("author")), manifest)
    scripts = p.get("scripts") if isinstance(p.get("scripts"), dict) else {}
    _npm_scripts(res, files, scripts, base, where, published=manifest == "package/package.json")
    _gyp(res, files, scripts, base, where)
    far = {}
    for block in ("dependencies", "optionalDependencies", "peerDependencies"):
        for n, v in (p.get(block) if isinstance(p.get(block), dict) else {}).items():
            if re.match(r"(?i)https?://|git\+https?://|git://", str(v)):
                far[n] = str(v)
    if far:
        res["remote"] += [f"{n}: {v}" for n, v in far.items()]
        plain = [v for v in far.values() if not re.match(r"(?i)(?:git\+)?(?:https?|git)://(?:www\.)?(?:github|gitlab|bitbucket|codeload\.github)\.(?:com|org)/", v)]
        res["findings"].append(_f("npm_remote_dependency", "high" if plain else "medium", "It takes " + ("dependencies from an address outside the registry" if len(far) > 1 else "a dependency from an address outside the registry")
                                  + ", which npm downloads at install time and whose contents can change: " + ", ".join(f"{n} ({v})" for n, v in list(far.items())[:5]), where, "\n".join(far.values()), "T1195.002"))
    bins = p.get("bin") if isinstance(p.get("bin"), dict) else {}
    taken = sorted(set(bins) & _COMMON_COMMANDS - {str(p.get("name"))})
    if taken:
        res["findings"].append(_f("npm_command_hijack", "medium", f"It installs commands with the name of well-known ones: {', '.join(taken)}", where, json.dumps(bins)[:400], "T1036.005"))
    main = p.get("main") or p.get("module") or ("index.js" if files.find("index.js", base) else "")
    if isinstance(main, str) and main:
        res["entry"] = files.find(main, base) or main
        does, seen = look(files.text(res["entry"]))
        if "invisible" in does or {"obfuscated", "network"} <= set(does) or {"chain", "dynamic"} <= set(does) or {"runtime", "process"} <= set(does):
            res["findings"].append(_f("npm_entry_hidden_code", "high", f"The code that runs when the package is used ({res['entry']}) {_say(does)}", where, seen, "T1027"))
    return res


def _npm_scripts(res: dict[str, Any], files: _Files, scripts: dict[str, Any], base: str, where: str, published: bool, name: str = "") -> None:
    """The scripts npm runs by itself; in a repository (not published), also the ones of its own ``npm install``."""
    from . import autostart
    whens = ("preinstall", "install", "postinstall", "preuninstall", "uninstall", "postuninstall")
    for when in whens if published else (*whens, "preprepare", "prepare", "postprepare", "prepublish"):
        written = str(scripts.get(when) or "").strip()
        if not written:
            continue
        cmd = autostart.expand(written, scripts)
        refs = [files.find(r, base) for r in re.findall(r"[\w@./\\-]+\.(?:c|m)?[jt]s\b|[\w@./\\-]+\.(?:sh|py|ps1|bat|cmd)\b", cmd)]
        refs += [files.find(r, base) for r in re.findall(r"\bnode\s+([\w@./\\-]+)", cmd)]
        called = _ONLY_REQUIRES.match(cmd)
        if called:
            refs.append(files.find(called[1], base))
        refs = [r for r in dict.fromkeys(refs) if r]
        usual = bool(_INLINE_USUAL.match(written)) and not autostart.strong(cmd)
        bad = None if called or usual else _INLINE_BAD.search(cmd) if published else autostart.strong(cmd)
        res["autorun"].append({"file": f"{name}scripts.{when}", "when": f"npm {when}", "does": [], "said": cmd[:300], "severity": "high" if bad else "info" if usual else "low"})
        if bad:
            res["findings"].append(_f("npm_install_command", "high", f"npm runs this by itself when the package is installed ({when}): {cmd[:300]}", where, cmd, "T1059.007"))
        elif not usual and published:
            res["findings"].append(_f("npm_install_script", "low", f"npm runs a script by itself when the package is installed ({when}): {cmd[:200]}", where, cmd, "T1059.007"))
        for r in refs:
            _autorun(res, files, r, f"npm {when}", where, "npm_install_code", "T1059.007")


_GYP_USUAL = re.compile(r"""^\s*(?:node|npx)\s+-[pe]\s+["'\\]*(?:require|import|process|try|\(?path)|^\s*(?:pkg-config|python3?\s+-c|uname|xcode-select|xcrun|getconf|[\w./-]*-config\b|echo\s)""")
_NATIVE = (".c", ".cc", ".cpp", ".cxx", ".m", ".mm", ".s", ".asm", ".rs", ".go", ".pyx", ".zig", ".swift")


def _gyp(res: dict[str, Any], files: _Files, scripts: dict[str, Any], base: str, where: str) -> None:
    """``binding.gyp``: npm builds by itself any package that has one, and its commands run then."""
    from . import autostart
    inside = [n for n in files.at if not base or n.startswith(f"{base}/")]
    if not any(PurePosixPath(n).name == "binding.gyp" and (str(PurePosixPath(n).parent) == (base or ".")) for n in inside):
        return
    native = any(n.lower().endswith(_NATIVE) for n in inside)
    for n in [n for n in inside if n.endswith((".gyp", ".gypi")) and not _vendored(n)][:20]:
        gyp = files.text(n)
        cmds = [m[1] for m in re.finditer(r"<!@?\(([^\n]{3,2000}?)\)(?=['\"\s,]|$)", gyp)]
        cmds += [" ".join(re.findall(r"""["']([^"'\n]{1,300})["']""", m[1])) for m in re.finditer(r"""["']action["']\s*:\s*\[([^\]]{3,2000})\]""", gyp)]
        for cmd in dict.fromkeys(cmds[:60]):
            if _GYP_USUAL.match(cmd) and not autostart.strong(cmd):
                continue
            when = "npm install, through " + PurePosixPath(n).name
            bad = autostart.strong(cmd)
            refs = autostart.called(files, cmd, str(PurePosixPath(n).parent) if "/" in n else "")
            sev = "high" if bad or refs and not native else "info"
            res["autorun"].append({"file": n, "when": when, "does": [], "said": cmd[:300], "severity": sev})
            if sev == "high":
                why = "" if bad else ", and there is nothing to compile in the package: the file is only there to run it"
                res["findings"].append(_f("npm_gyp_command", "high", f"{n} runs a command when the package is installed, without an install script{why}: {cmd[:200]}", where, cmd, "T1059.007"))
            for r in refs:
                _autorun(res, files, r, when, where, "npm_install_code", "T1059.007", worst="low" if native else "high")


def _person(a: Any) -> str:
    return str(a.get("name") or a.get("email") or "")[:200] if isinstance(a, dict) else str(a or "")[:200]


# --- VS Code ----------------------------------------------------------------------------------------
def _vscode(files: _Files, manifest: str, where: str) -> dict[str, Any]:
    p = files.json(manifest)
    base = str(PurePosixPath(manifest).parent)
    base = "" if base == "." else base
    res = _new("vscode", "VS Code extension", p.get("displayName") if not str(p.get("displayName") or "%").startswith("%") else p.get("name"), p.get("version"), p.get("publisher"), manifest)
    res["id"] = f"{p.get('publisher') or ''}.{p.get('name') or ''}"
    events = [str(e) for e in p.get("activationEvents") or []] if isinstance(p.get("activationEvents"), list) else []
    res["activation"] = events[:60]
    always = [e for e in events if e in ("*", "onStartupFinished")]
    when = "when VS Code opens" if always else "when it is used (" + (", ".join(events[:3]) or "its commands and languages") + ")"
    for k in ("main", "browser"):
        if isinstance(p.get(k), str):
            name = files.find(p[k], base)
            res["entry"] = res["entry"] or name or p[k]
            _autorun(res, files, name, when, where, "vscode_activation_code", "T1176.002", worst="low")
    contributes = p.get("contributes") if isinstance(p.get("contributes"), dict) else {}
    only_looks = contributes and set(contributes) <= {"themes", "iconThemes", "productIconThemes", "snippets", "colors"}
    if only_looks and res["autorun"]:
        res["findings"].append(_f("vscode_theme_with_code", "medium", "It says it is only a theme or snippets, which need no code, but it has a program that runs " + when, where, res["entry"], "T1176.002"))
    pack = [str(x) for k in ("extensionPack", "extensionDependencies") for x in (p.get(k) if isinstance(p.get(k), list) else [])]
    if pack:
        res["remote"] += pack[:60]
        res["findings"].append(_f("vscode_extension_pack", "info", f"It installs other extensions with it: {', '.join(pack[:8])}", where, "\n".join(pack)))
    if always:
        res["findings"].append(_f("vscode_starts_alone", "info", f"It starts by itself every time VS Code opens ({', '.join(always)})", where, ", ".join(events), "T1176.002"))
    scripts = p.get("scripts") if isinstance(p.get("scripts"), dict) else {}
    if scripts.get("vscode:uninstall"):
        res["autorun"].append({"file": "scripts.vscode:uninstall", "when": "when it is removed", "does": [], "said": str(scripts["vscode:uninstall"])[:300], "severity": "info"})
    return res


# --- browser extensions ------------------------------------------------------------------------------
def crx_id(data: bytes) -> tuple[str, str]:
    """(extension id, format) from the header of a CRX file: the id is the hash of the key that signs it."""
    if data[:4] != b"Cr24" or len(data) < 16:
        return "", ""
    version, size = struct.unpack("<II", data[4:12])
    if version == 2:
        return _id_of(hashlib.sha256(data[16:16 + size]).digest()), "CRX2"
    head = data[12:12 + min(size, 1 << 20)]
    for num, val in _proto(head):
        if num == 10000:                                                  # signed_header_data { crx_id = 1 }
            raw = next((v for n, v in _proto(val) if n == 1), b"")
            if len(raw) == 16:
                return _id_of(raw), "CRX3"
    return "", "CRX3"


def _id_of(digest: bytes) -> str:
    return "".join(chr(97 + int(c, 16)) for c in digest[:16].hex())


def _proto(b: bytes) -> list[tuple[int, bytes]]:
    """The length-delimited fields of a protobuf message; empty from the first thing that is not one."""
    out, i = [], 0

    def varint(i: int) -> tuple[int, int]:
        v = s = 0
        while i < len(b) and s < 64:
            v |= (b[i] & 127) << s
            s += 7
            i += 1
            if not b[i - 1] & 128:
                return v, i
        return -1, len(b)
    while i < len(b):
        key, i = varint(i)
        size, i = varint(i)
        if key < 0 or key & 7 != 2 or size < 0 or i + size > len(b):
            break
        out.append((key >> 3, b[i:i + size]))
        i += size
    return out


def _browser(files: _Files, manifest: str, where: str, header: bytes = b"") -> dict[str, Any]:
    p = files.json(manifest)
    base = str(PurePosixPath(manifest).parent)
    base = "" if base == "." else base
    name = str(p.get("name") or "")
    m = re.fullmatch(r"__MSG_(\w+)__", name)
    if m:                                                                 # the name is in the language files
        lang = p.get("default_locale") or "en"
        msgs = files.json(files.find(f"_locales/{lang}/messages.json", base))
        name = str((next((v for k, v in msgs.items() if k.lower() == m[1].lower()), {}) or {}).get("message") or name)
    res = _new("browser", "Browser extension", name, p.get("version"), _person(p.get("author") or p.get("developer")), manifest)
    ident, kind = crx_id(header)
    if not ident and isinstance(p.get("key"), str):
        try:
            ident = _id_of(hashlib.sha256(base64.b64decode(p["key"])).digest())
        except ValueError:
            pass
    gecko = next((g.get("gecko") for g in (p.get("browser_specific_settings"), p.get("applications")) if isinstance(g, dict) and isinstance(g.get("gecko"), dict)), {}) or {}
    res["id"] = ident or str(gecko.get("id") or "")
    res["format"] = kind or ("XPI" if gecko or any(n.upper().startswith("META-INF/") for n in files.at) else "")
    lists = {k: [str(x) for x in p.get(k) if isinstance(x, str)] for k in ("permissions", "optional_permissions", "host_permissions", "optional_host_permissions") if isinstance(p.get(k), list)}
    asked = [*lists.get("permissions", []), *lists.get("host_permissions", [])]
    hosts = [x for x in asked if "://" in x or x == "<all_urls>"]
    matches = [str(x) for c in p.get("content_scripts") or [] if isinstance(c, dict) for x in c.get("matches") or []]
    everywhere = any(_EVERYWHERE.match(h) for h in hosts)
    in_pages = any(_EVERYWHERE.match(h) for h in matches)
    for x in dict.fromkeys([*asked, *lists.get("optional_permissions", [])]):
        if "://" in x or x == "<all_urls>":
            continue
        sev, said = PERMISSIONS.get(x, ("info", ""))
        res["permissions"].append({"name": x, "severity": sev, "said": said, "optional": x not in asked})
    for h in dict.fromkeys([*hosts, *matches]):
        res["permissions"].append({"name": h, "severity": "medium" if _EVERYWHERE.match(h) else "info", "said": "every page" if _EVERYWHERE.match(h) else "these pages",
                                   "optional": False})
    have = {x["name"] for x in res["permissions"] if not x["optional"]}
    strong = [x for x in ("debugger", "cookies", "webRequestBlocking", "webRequest", "scripting", "proxy", "nativeMessaging", "management", "clipboardRead", "tabCapture", "desktopCapture", "userScripts") if x in have]
    if "debugger" in have or ((everywhere or in_pages) and {"cookies", "proxy", "webRequestBlocking", "management"} & have):
        res["findings"].append(_f("browser_wide_access", "medium", "It can read and change " + ("every page" if everywhere or in_pages else "what the browser does") + f", with {', '.join(strong)}: enough to take open sessions and what is typed. "
                                  "Password managers and blockers ask for this too", where, ", ".join([*asked, *matches])[:600], "T1176.001"))
    bg = p.get("background") if isinstance(p.get("background"), dict) else {}
    runs = [str(x) for x in [bg.get("service_worker"), *(bg.get("scripts") or [])] if x]
    if bg.get("page"):
        page = files.find(str(bg["page"]), base)
        runs += re.findall(r"<script[^>]+src=[\"']([^\"']+)", files.text(page))
    for r in runs:
        _autorun(res, files, files.find(r, base), "in the background, since the browser opens", where, "browser_background_code", "T1176.001", worst="low")
    for c in p.get("content_scripts") or []:
        for r in (c.get("js") or []) if isinstance(c, dict) else []:
            _autorun(res, files, files.find(str(r), base), "in the pages: " + ", ".join(map(str, (c.get("matches") or [])[:3])), where, "browser_page_code", "T1176.001", worst="low")
    res["entry"] = files.find(runs[0], base) if runs else ""
    code = {a["file"]: files.text(a["file"]) for a in res["autorun"]}
    for n, t in code.items():
        if re.search(r"(?:fetch|XMLHttpRequest|importScripts)[\s\S]{0,1500}(?:\beval\s*\(|new\s+Function\s*\(|createElement\([\"']script[\"']\)[\s\S]{0,200}(?:textContent|text|innerHTML)\s*=)|importScripts\(\s*[\"']https?://", t):
            res["findings"].append(_f("browser_remote_code", "high", f"{n} downloads code and runs it: what the extension does is decided from outside and can change after its review", where,
                                      "", "T1105"))
            break
    csp = p.get("content_security_policy")
    csp = " ".join(map(str, csp.values())) if isinstance(csp, dict) else str(csp or "")
    if re.search(r"script-src[^;]*(?:'unsafe-eval'|https?://)", csp):
        res["findings"].append(_f("browser_csp_open", "medium", "Its security policy allows running text as code or loading scripts from the internet", where, csp, "T1059.007"))
    update = str(p.get("update_url") or gecko.get("update_url") or "")
    if update:
        res["update_url"] = update
        if not _STORES.match(update):
            res["remote"].append(update)
            res["findings"].append(_f("browser_own_updates", "medium", f"It updates itself from outside the browser's store: {update}", where, update, "T1176.001"))
    rules = [str(r.get("path")) for r in ((p.get("declarative_net_request") or {}).get("rule_resources") or []) if isinstance(r, dict)] if isinstance(p.get("declarative_net_request"), dict) else []
    for r in rules[:10]:
        t = files.text(files.find(r, base))
        if re.search(r"(?i)\"header\"\s*:\s*\"(?:content-security-policy|x-frame-options)\"[^}]*\"remove\"|\"remove\"[^}]*\"(?:content-security-policy|x-frame-options)\"", t):
            res["findings"].append(_f("browser_removes_protection", "high", "It takes the security headers (Content-Security-Policy, X-Frame-Options) off the pages, so that its code can run in them", where, r, "T1176.001"))
    if res["format"] == "XPI" and not any(re.match(r"(?i)META-INF/(?:mozilla\.rsa|cose\.sig)$", n) for n in files.at):
        res["findings"].append(_f("browser_unsigned", "low", "It has no Mozilla signature: Firefox only accepts it in its developer versions or if the policy allows it", where))
    return res


# --- PyPI ----------------------------------------------------------------------------------------------
_PTH_USUAL = re.compile(r"^import __editable___\w+; ?__editable___\w+\.install\(\)|"
                        r"^import os; var = 'SETUPTOOLS_USE_DISTUTILS'|^import _virtualenv\s*$|^import coverage; coverage\.process_startup\(\)|^import sys, types, os;has_mfs|^import a1_coverage\s*$|"
                        r"^import sys, ?types, ?os; ?p = os\.path\.join\(sys\._getframe\(1\)\.f_locals\['sitedir'\]|^import sys; exec\('import os\\n\\nif os\.getenv\(\"COVERAGE_PROCESS_START\"\)")


def _pypi(files: _Files, meta: str, where: str) -> dict[str, Any]:
    wheel = PurePosixPath(meta).name == "METADATA"
    head = files.text(meta).split("\n\n", 1)[0]
    fields = {k.lower(): v.strip() for k, v in re.findall(r"(?m)^([\w-]+):\s*(.*)$", head)}
    res = _new("pypi", "Python package (wheel)" if wheel else "Python package (source)", fields.get("name"), fields.get("version"), fields.get("author") or fields.get("author-email"), meta)
    base = str(PurePosixPath(meta).parent.parent if wheel else PurePosixPath(meta).parent)
    base = "" if base == "." else base
    _text_payload(res, files, meta, where)
    if not wheel:
        _setup(res, files, files.find("setup.py", base), where)
        _backend(res, files, base, where)
    for n in files.at:
        leaf = PurePosixPath(n).name.lower()
        if str(PurePosixPath(n).parent) not in (base or ".", "") and not re.search(r"\.data/(?:pure|plat)lib$", str(PurePosixPath(n).parent)):
            continue                                                       # Python only reads them where the packages are, not inside one
        if leaf.endswith(".pth"):
            code = [ln for ln in files.text(n).splitlines() if re.match(r"import[ \t]", ln)]
            odd = [ln for ln in code if not _PTH_USUAL.match(ln)]
            if code:
                res["autorun"].append({"file": n, "when": "every time Python starts", "does": [], "said": code[0][:300], "severity": "high" if odd else "info"})
            if odd:
                for m in re.finditer(r"\bimport[ \t]+([\w., ]{1,300})", " ; ".join(odd)):
                    for mod in m[1].split(","):                            # a module of the package itself: it is the one that runs
                        _autorun(res, files, files.find(mod.strip().split(" ")[0].replace(".", "/") or "-", str(PurePosixPath(n).parent) if "/" in n else ""), "every time Python starts", where,
                                 "pypi_start_code", "T1546.018")
                bad = any(re.search(r"\b(?:exec|eval)\s*\(|b(?:64|85|32)decode|base64|subprocess|urllib|socket|os\.system|popen|marshal|zlib|fromhex|https?://", ln) for ln in odd)
                res["findings"].append(_f("pypi_pth_code", "high" if bad else "medium", f"{n} has code that Python runs every time it starts, whatever program it opens", where, "\n".join(odd), "T1546.018"))
                if bad:
                    res["carried"].append((PurePosixPath(n).name + ".py", "\n".join(odd).encode(), f"what {n} runs every time Python starts"))
        elif leaf in ("sitecustomize.py", "usercustomize.py") and wheel:
            res["findings"].append(_f("pypi_sitecustomize", "high", f"It installs {leaf}, which Python runs by itself every time it starts", where, files.text(n)[:400], "T1546.018"))
            _autorun(res, files, n, "every time Python starts", where, "pypi_start_code", "T1546.018")
    if wheel:
        _record(res, files, str(PurePosixPath(meta).parent), where)
        top = fields.get("name", "").replace("-", "_").lower()
        name = files.find(f"{top}/__init__.py", base)
        if name:
            res["entry"] = name
            does, seen = look(files.text(name))
            if _judge(does) == "high":
                res["findings"].append(_f("pypi_import_code", "high", f"The code that runs when the package is imported ({name}) {_say(does)}", where, seen, "T1059.006"))
            for sub in _imported(files, name, base, top):
                does, seen = look(files.text(sub))
                if _judge([d for d in does if d != "secrets"]) == "high":
                    res["findings"].append(_f("pypi_import_code", "high", f"{sub}, which the package loads when it is imported, {_say(does)}", where, seen, "T1059.006"))
    far = [f"{d[1]}: {d[2]}" for d in re.finditer(r"(?mi)^Requires-Dist:\s*([\w.-]+)[^@\n]*@\s*(\S+)", head)]
    if far:
        res["remote"] += far
        res["findings"].append(_f("pypi_remote_dependency", "medium", f"It takes dependencies from an address outside PyPI: {', '.join(far[:5])}", where, "\n".join(far), "T1195.002"))
    return res


def _imported(files: _Files, init: str, base: str, top: str) -> list[str]:
    """The modules of the package that its ``__init__`` loads."""
    here = str(PurePosixPath(init).parent)
    names = []
    for m in re.finditer(r"(?m)^[ \t]*from[ \t]+\.([\w.]*)[ \t]+import[ \t]+\(?([\w, \t]{0,2000})", files.text(init)[:400_000]):
        names += [(here, m[1])] if m[1] else [(here, x.strip().split(" ")[0]) for x in m[2].split(",")]
    names += [(base, m[1]) for m in re.finditer(rf"(?m)^[ \t]*(?:from|import)[ \t]+({re.escape(top)}\.[\w.]+)", files.text(init)[:400_000])] if top else []
    got = [files.find(n.replace(".", "/"), at) for at, n in dict.fromkeys(names) if n]
    return [g for g in dict.fromkeys(got) if g.endswith(".py") and g != init][:60]


def _backend(res: dict[str, Any], files: _Files, base: str, where: str) -> None:
    """``pyproject.toml``: the programs of the package that build it, which run when it is installed from source."""
    import tomllib
    try:
        doc = tomllib.loads(files.text(files.find("pyproject.toml", base) or "-"))
    except (tomllib.TOMLDecodeError, RecursionError):
        return
    build = doc.get("build-system") if isinstance(doc.get("build-system"), dict) else {}
    tool = doc.get("tool") if isinstance(doc.get("tool"), dict) else {}
    names = []
    if isinstance(build.get("backend-path"), list) and isinstance(build.get("build-backend"), str):
        names += [files.find(build["build-backend"].split(":")[0].replace(".", "/"), str(PurePosixPath(base) / str(p)) if base else str(p)) for p in build["backend-path"][:10]]
    if "hatch" in tool and re.search(r"(?m)^\s*\[tool\.hatch\.(?:[\w.]+\.)?hooks\.custom\]", files.text(files.find("pyproject.toml", base))):
        names += [files.find(p, base) for p in ("hatch_build.py", *re.findall(r"""(?m)^\s*path\s*=\s*["']([\w./-]+\.py)["']""", files.text(files.find("pyproject.toml", base))))]
    poetry = (tool.get("poetry") or {}).get("build") if isinstance(tool.get("poetry"), dict) else None
    script = poetry if isinstance(poetry, str) else poetry.get("script") if isinstance(poetry, dict) else ""
    names += [files.find(str(script), base)] if script else []
    for n in dict.fromkeys(x for x in names if x):
        _autorun(res, files, n, "pip install, from source", where, "pypi_setup_code", "T1059.006")


def _text_payload(res: dict[str, Any], files: _Files, name: str, where: str) -> None:
    """A program written as text in the description: a page that everybody can read is also a place to keep the next stage."""
    from . import media
    text = re.sub(rb"data:(?:image|font)/[^\s\"')>]{1,4000000}", b"", files.bytes(name))
    got = next(media.marked(text, []), None) if len(text) > 120 else None
    if got:
        res["findings"].append(_f("devpkg_text_payload", "high", f"{name} has a program written in its text ({got[2]}, {len(got[1])} bytes): {got[0]}", where, got[1][:600].decode("utf-8", "replace"), "T1027.009"))
        res["carried"].append((f"{PurePosixPath(name).name}.payload.{got[2]}", got[1], f"written in the text of {name} ({got[0]})"))


def _setup(res: dict[str, Any], files: _Files, name: str, where: str) -> None:
    """``setup.py`` of a source package: a program that runs when it is installed."""
    if not name:
        return
    t = files.text(name)
    does, seen = look(t)
    own = re.search(r"class\s+\w+\s*\(\s*(?:\w+\.)?(install|develop|egg_info|build_py|bdist_wheel)\s*\)", t)
    sev = _judge(does)
    res["autorun"].append({"file": name, "when": "pip install, from source", "does": does, "said": _say(does) + (f"; its own {own[1]} step" if own else ""), "severity": sev})
    if sev in ("high", "medium"):
        res["findings"].append(_f("pypi_setup_code", sev, f"{name} runs by itself when the package is installed and {_say(does)}" + (f", from its own {own[1]} step" if own else ""), where, seen, "T1059.006"))


def _record(res: dict[str, Any], files: _Files, info: str, where: str) -> None:
    """The files of a wheel against its own list (RECORD): one added or changed later is not in it, or has another hash."""
    text = files.text(f"{info}/RECORD")
    if not text:
        return
    listed: dict[str, str] = {}
    try:
        for row in csv.reader(io.StringIO(text)):
            if row:
                listed[_norm(row[0])] = row[1] if len(row) > 1 else ""
    except csv.Error:
        return
    extra, other = [], []
    for n in files.at:
        if re.search(r"(?:^|/)RECORD(?:\.jws|\.p7s)?$|/$", n):
            continue
        if n not in listed:
            extra.append(n)
            continue
        want = listed[n].partition("=")
        if want[0] == "sha256":
            data = files.bytes(n)
            if len(data) < _READ and base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode() != want[2].rstrip("="):
                other.append(n)
    if extra or other:
        res["findings"].append(_f("pypi_record_mismatch", "medium", "The files are not those of its own list (RECORD): " + "; ".join(
            x for x in (f"changed {', '.join(other[:5])}" if other else "", f"not listed {', '.join(extra[:5])}" if extra else "") if x) + ". The package was altered after it was built", where, "\n".join(other + extra), "T1195.002"))


# --- the archive -----------------------------------------------------------------------------------------
def _new(kind: str, label: str, name: Any, version: Any, publisher: Any, manifest: str) -> dict[str, Any]:
    return {"kind": kind, "label": label, "name": str(name or "")[:200], "version": str(version or "")[:80], "publisher": str(publisher or "")[:200], "id": "", "manifest": manifest, "entry": "",
            "autorun": [], "carried": [], "permissions": [], "activation": [], "remote": [], "findings": []}


def _vendored(name: str) -> bool:
    return bool(re.search(r"(?:^|/)(?:node_modules|bower_components|site-packages|vendor)/", name))


def read(entries: list[tuple[str, str | None]], where: str, header: bytes = b"") -> dict[str, Any] | None:
    """What the archive is as a package or a repository, or None. ``entries``: (name inside, local file). ``header``: first bytes of the archive (CRX)."""
    from . import autostart
    files = _Files(entries)
    own = sorted((n for n in files.at if not _vendored(n)), key=lambda n: (n.count("/"), len(n)))
    by_leaf: dict[str, list[str]] = {}
    for n in own:
        by_leaf.setdefault(PurePosixPath(n).name.lower(), []).append(n)
    for n in by_leaf.get("package.json", [])[:3]:
        p = files.json(n)
        if n.count("/") <= 1 and isinstance(p.get("engines"), dict) and p["engines"].get("vscode"):
            return _done(_vscode(files, n, where), files, where)
    for n in by_leaf.get("manifest.json", [])[:3]:
        if n.count("/") <= 1 and files.json(n).get("manifest_version") in (2, 3):
            return _done(_browser(files, n, where, header), files, where)
    for n in by_leaf.get("metadata", []):
        if PurePosixPath(n).parent.name.lower().endswith(".dist-info") and n.count("/") == 1:
            return _whole(_pypi(files, n, where), files, own, where)
    for n in by_leaf.get("pkg-info", []):
        if n.count("/") <= 1 and ".egg-info/" not in n:
            return _whole(_pypi(files, n, where), files, own, where)
    for n in by_leaf.get("package.json", [])[:3]:
        p = files.json(n)
        if n.count("/") <= 1 and p.get("name") and p.get("version"):
            return _whole(_npm(files, n, where), files, own, where)
    top = own[0].split("/")[0] if own and all(n.startswith(own[0].split("/")[0] + "/") for n in own) else ""
    res = _new("repo", "Source code repository", top, "", "", "")
    if not autostart.scan(res, files, own, where):
        return None
    _projects(res, files, own, where)
    return _done(res, files, where)


def _whole(res: dict[str, Any], files: _Files, own: list[str], where: str) -> dict[str, Any]:
    """A package, and what its files would run as a repository."""
    from . import autostart
    if autostart.scan(res, files, own, where) and res["kind"] == "npm" and res["manifest"] != "package/package.json":
        res["label"] = "Source code repository (npm project)"
    _projects(res, files, own, where)
    for n in own:
        if PurePosixPath(n).name.lower() in ("readme.md", "readme.rst", "readme.txt", "readme") and n.count("/") <= 1:
            _text_payload(res, files, n, where)
    return _done(res, files, where)


def _projects(res: dict[str, Any], files: _Files, own: list[str], where: str) -> None:
    """The other projects of a repository: what ``npm install`` or ``pip install`` would run in each."""
    for n in [n for n in own if PurePosixPath(n).name == "package.json" and n != res["manifest"] and not re.search(r"(?i)(?:^|/)(?:tests?|__tests__|fixtures|templates?)/", n)][:40]:
        p, base = files.json(n), str(PurePosixPath(n).parent)
        scripts = p.get("scripts") if isinstance(p.get("scripts"), dict) else {}
        if res["manifest"] != "package/package.json":                     # in a published package nobody installs these
            _npm_scripts(res, files, scripts, "" if base == "." else base, where, published=False, name=f"{n}: ")
    if res["kind"] == "repo":
        for n in [n for n in own if PurePosixPath(n).name == "setup.py"][:5]:
            _setup(res, files, n, where)


def _done(res: dict[str, Any], files: _Files, where: str) -> dict[str, Any]:
    """Adds the code hidden in invisible characters of any file, the headline and the counts."""
    told = {a["file"] for a in res["autorun"] if "invisible" in a["does"]}
    hidden = [n for n in files.at if n not in told and n.lower().endswith((".js", ".cjs", ".mjs", ".ts", ".py", ".json", ".html", ".sh", ".md", ".mdc", ".cursorrules", ".windsurfrules", ".yml", ".yaml")) and _INVISIBLE.search(files.text(n))]
    if hidden:
        res["findings"].append(_f("devpkg_invisible_code", "high", f"Text hidden in characters that are not seen, in {', '.join(hidden[:5])}: an editor shows a blank line where there is code or data", where, "\n".join(hidden), "T1027"))
    who = f" {res['version']}" if res["version"] else ""
    res["findings"].insert(0, _f("devpkg_identified", "info", f"{res['label']}: {res['name']}{who}" + (f", by {res['publisher']}" if res["publisher"] else "") + (f" (id {res['id']})" if res["id"] else ""), where))
    res.update(module="devpkg", status="ok_with_findings" if len(res["findings"]) > 1 else "ok", counts={"findings": len(res["findings"])})
    return res


def carry(res: dict[str, Any] | None, folder: Path) -> list[tuple[str, str, str]]:
    """Writes apart what the package keeps where nobody looks for a program (its description, a "font"), so that it is analysed as the
    script it is. (file, name, where it was)."""
    out = []
    for name, data, origin in (res.pop("carried", None) or [])[:8] if res else []:
        try:
            folder.mkdir(parents=True, exist_ok=True)
            safe = re.sub(r"[^\w.-]+", "_", name)[-80:]
            dest = folder / f"{len(out)}_{safe}"
            dest.write_bytes(data)
        except OSError:
            continue
        out.append((str(dest), name, origin))
    return out


def light(name: str, path: str) -> bool:
    """A library file of a package (``node_modules``…) that is only looked at quickly: nothing in it stands out. There can be
    thousands, and they are the same published ones that everybody has; one that does something odd is analysed whole."""
    if not _vendored(_norm(name)) or not name.lower().endswith((".js", ".cjs", ".mjs", ".ts", ".map", ".json", ".css", ".md", ".txt", ".html", ".yml", ".flow", ".coffee", ".py")):
        return False
    try:
        if Path(path).stat().st_size > _READ:
            return False
        text = Path(path).read_text("utf-8", "replace")
    except OSError:
        return False
    return _judge(look(text)[0]) not in ("high", "medium")
