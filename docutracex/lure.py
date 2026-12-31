"""Pages that make the reader run something with their own hands (ClickFix and the ones that came after it).

A button copies a command, and the page says where to paste it: the Run box (ClickFix), a terminal (TerminalFix), the address bar of
the File Explorer (FileFix), the Terminal of a Mac. Others need no paste: a link that opens the Script Editor of macOS with the
script already written. And in ConsentFix what is pasted goes the other way: the address with the code of a real sign-in.

Many honest pages have a button that copies a command and ask to open a terminal: a package manager, the documentation of a tool.
What tells them apart is not the button but the command (hidden window, base64, a false text at the end, an address by number) and
the instructions. Nothing runs: the scripts of the page are followed by the static evaluator."""

from __future__ import annotations

import html as _html
import re
import urllib.parse
from html.parser import HTMLParser
from typing import Any

MAX_CODE = 2 * 1024 * 1024
MAX_COMMAND = 256 * 1024
MAX_ITEMS = 40
NEAR = 900                      # characters between one step and the next

# --- the command -------------------------------------------------------------------------------------------------------------------

_RUNNER = r"(?:powershell|pwsh|cmd|mshta|msiexec|curl|rundll32|regsvr32|wscript|cscript|conhost|wt|bash|zsh|sh|osascript|python3?|node|finger|nslookup|certutil)"
# what an instruction for installing something does not need
_BAD: tuple[tuple[str, str], ...] = (
    ("opens no window", r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}\s[-/]w(?:i\w*)?\s+[\"']?(?:h\w*|1)\b|\bconhost(?:\.exe)?\s+--headless|\bstart\s+/(?:min|b)\b"),
    ("its text is encoded", r"(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}\s[-/]e(?:nc?|ncoded\w*|c)?\s+[\"']?[A-Za-z0-9+/=]{16}|FromBase64String|"
                            r"\bbase64\s+(?:-d|-D|--decode)\b|\bxxd\s+-r|\[char\]\s*(?:0x)?\d"),
    ("downloads and runs with a program of Windows", r"\bmshta(?:\.exe)?\s+[\"']?(?:https?:|\\\\|vbscript:|javascript:)|\bmsiexec(?:\.exe)?\b[^\n]{0,80}https?:|\b(?:rundll32|regsvr32)(?:\.exe)?\b[^\n]{0,200}(?:https?:|\\\\)|"
                            r"\bcertutil(?:\.exe)?\b[^\n]{0,60}urlcache|\bbitsadmin\b[^\n]{0,60}/transfer|\b(?:DownloadString|DownloadFile|DownloadData)\b"),
    ("takes the order from another computer", r"\bfinger(?:\.exe)?\s+\S*@|\bnslookup\b[^\n]{0,300}\|\s*(?:findstr|for|cmd|find)\b|\bfor\s+/f\b[^\n]{0,200}\b(?:nslookup|finger|curl)\b|\bnet1?(?:\.exe)?\s+use\b[^\n]{0,200}(?:https?:|\\\\)|"
                            r"\\\\[\w.-]+@(?:SSL|\d+)\b|Resolve-DnsName\b[^\n]{0,300}(?:iex|Invoke-Expression)"),
    ("takes off the quarantine mark of macOS", r"\bxattr\s+-\w*[cd]"),
    ("runs AppleScript", r"\bosascript\s+-e\b"),
    ("runs what it leaves in a temporary folder", r"(?:/tmp/|\$TMPDIR|/var/tmp/)[^\n]{0,200}(?:chmod\s+\+?\w+|nohup|&&\s*(?:/tmp|open\b))|\bcmd(?:\.exe)?\s+/[ck]\b[^\n]{0,300}\bcurl\b[^\n]{0,300}(?:%temp%|%tmp%|%appdata%|%localappdata%|\\Temp\\)[^\n]{0,300}&"),
    ("downloads from an address without a name", r"\b(?:curl|wget|iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n]{0,200}(?:https?://)?\b(?:\d{1,3}\.){3}\d{1,3}\b"),
)
_DECOY = re.compile(r"(?is)" + _RUNNER + r"\b.{0,8000}(?:#|\brem\b|&&?\s*echo|<!--|::)\s*[^\n]{0,60}(?:not a robot|no soy un robot|re?-?captcha|human verif|verif\w+ (?:id|code|hash|complete)|cloudflare|ray[ -]?id|security check)")
# FileFix: at the end, what the address bar shows: the path of a document
_FALSE_PATH = re.compile(r"(?is)" + _RUNNER + r"\b.{1,8000}?(?:#|;|&|\|)\s*(?:rem\s+)?[\"']?(?:[A-Z]:\\|\\\\)[^\n\"'|<>*?]{3,240}\.(?:docx?|xlsx?|pptx?|pdf|txt|csv|zip|msg)\b[\"'\s]*$")
_PADDED = re.compile(r"(?i)" + _RUNNER + r"\b[^\n]{1,8000}?[ \t\u00a0]{40,}\S")
# what installers do too: it depends on the page around it
_INSTALLER = re.compile(r"(?i)\b(?:curl|wget)\b[^\n]{0,400}\|\s*(?:sudo\s+)?(?:\w{1,40}=[^\s=]{0,200}\s{1,5}){0,5}(?:ba|z|da)?sh\b|\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|"
                        r"\b(?:irm|iwr|Invoke-RestMethod|Invoke-WebRequest)\b[^\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b|\b(?:iex|Invoke-Expression)\b[^\n]{0,100}\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod)\b")
_BAD_RX = tuple((why, re.compile("(?i)" + rx)) for why, rx in _BAD)


def judge(command: str) -> tuple[str, list[str]]:
    """("high" | "medium" | "", why): ``high`` = no honest instruction is written so; ``medium`` = it downloads and runs, as installers do."""
    text = command if len(command) <= 24_000 else command[:16_000] + "\n" + command[-8000:]      # what tells it is at the ends
    why = [w for w, rx in _BAD_RX if rx.search(text)]
    if _DECOY.search(text):
        why.append("ends in a false check for humans")
    if _FALSE_PATH.search(text.rstrip()):
        why.append("ends in the path of a document, which is all that the address bar shows")
    elif _PADDED.search(text):
        why.append("pushes a part out of sight with spaces")
    if why:
        return "high", why
    return ("medium", ["downloads a script and runs it"]) if _INSTALLER.search(text) else ("", [])


def extension(command: str) -> str:
    """The language it is written in, for its analysis."""
    from . import pasted
    if re.match(r"(?is)\s*(?:tell\s+app|do\s+shell\s+script|set\s+\w+\s+to\b)", command):
        return ".applescript"
    kind = pasted.guess(command)
    if kind == "text":
        kind = "shell" if re.search(r"\|\s*(?:ba|z)?sh\b|/tmp/|\bosascript\b", command) else "batch"
    return pasted.KINDS[kind][0] if kind in ("batch", "powershell", "shell", "vbscript", "python", "javascript") else ".bat"


# --- links that carry the script -----------------------------------------------------------------------------------------------------

_AS_LINK = re.compile(r"(?i)applescript:(?://|%2f%2f)[^\"'<>\s`]{1,200000}")


def applescript(url: str) -> str:
    """The script that an ``applescript://com.apple.scripteditor?action=new&script=…`` link leaves written in the Script Editor."""
    if url.lstrip()[:12].lower() != "applescript:":
        return ""
    query = url.split("?", 1)[1] if "?" in url else ""
    for part in query.split("&"):
        name, _, value = part.partition("=")
        if name.lower() == "script":
            return urllib.parse.unquote(value)[:MAX_COMMAND].replace("\r\n", "\n").replace("\r", "\n").strip()
    return ""


# --- the instructions ----------------------------------------------------------------------------------------------------------------

_PRESS = r"(?:press|hold|hit|push|puls[ae]|presion[ae]|mant[eé]n(?:ga)?|appuyez|maintenez|dr[uü]cken|halten|premi|tieni|pressione|prima|carregue)"
_WIN = r"(?:\bwin(?:dows)?\b|\bmeta\b|⊞|🪟)"
STEPS: dict[str, re.Pattern[str]] = {k: re.compile("(?i)" + v) for k, v in {
    "run": rf"\b{_PRESS}\b.{{0,60}}{_WIN}.{{0,25}}\bR\b|{_WIN}(?:[- ]?(?:key|taste|tecla|touche|logo))?\s*\+\s*R\b|\b(?:run|ejecutar|ex[eé]cuter|ausf[uü]hren|esegui|executar)\s+(?:dialog|window|box|command)\b",
    "winx": rf"{_WIN}(?:[- ]?(?:key|taste|tecla|touche|logo))?\s*\+\s*X\b",
    "terminal": r"\b(?:open|launch|start)\s+(?:up\s+)?(?:the\s+|a\s+|your\s+)?(?:windows\s+)?(?:terminal|powershell|command prompt|spotlight)\b|"
                r"\b(?:abr[aei]r?|abra|ouvr(?:ez|ir)|[oö]ffnen(?:\s+sie)?|apri(?:re)?)\s+(?:la\s+|el\s+|le\s+|das\s+|il\s+|o\s+|una?\s+|un\s+)?(?:terminal[e]?|powershell|s[ií]mbolo del sistema|invite de commandes|eingabeaufforderung|prompt)\b|"
                r"\btype\s+[\"'“]?terminal\b|(?:⌘|\bcmd|\bcommand)\s*\+\s*space\b",
    "explorer": r"\b(?:file\s+explorer|explorador\s+de\s+archivos|explorateur\s+de\s+fichiers|datei-?explorer|esplora\s+(?:file|risorse)|explorador\s+de\s+(?:ficheiros|arquivos))\b",
    "bar": r"\baddress\s+bar\b|\bbarra\s+de\s+(?:direcci[oó]n(?:es)?|endere[cç]os?)\b|\bbarre\s+d.adresse\b|\badress(?:leiste|zeile)\b|\bbarra\s+degli\s+indirizzi\b|\b(?:ctrl|strg)\s*\+\s*L\b|\balt\s*\+\s*D\b",
    "console": r"\bF12\b|\b(?:ctrl|strg)\s*\+\s*shift\s*\+\s*[IJ]\b|\b(?:developer|browser)\s+(?:tools|console)\b|\bconsola\s+del\s+navegador\b",
    "editor": r"\bscript\s+editor\b|\beditor\s+de\s+scripts\b",
    "paste": r"\b(?:ctrl|strg)\s*\+\s*V\b|(?:⌘|\bcommand|\bcmd)\s*\+\s*V\b|"
             r"\b(?:paste|pegue|pega|pegar|p[eé]guel[oa]|collez|coller|einf[uü]gen|incolla(?:re)?|cole|colar)\b.{0,80}\b(?:enter|intro|entr[eé]e|eingabetaste|invio|code|command|c[oó]digo|comando|commande|befehl|return|path|ruta|chemin|pfad|percorso|caminho)\b",
    "human": r"verify\s+(?:that\s+)?you\s+are\s+(?:a\s+)?human|i.?m\s+not\s+a\s+robot|no\s+soy\s+un\s+robot|je\s+ne\s+suis\s+pas\s+un\s+robot|ich\s+bin\s+kein\s+roboter|non\s+sono\s+un\s+robot|n[aã]o\s+sou\s+(?:um\s+)?rob[oôó]|"
             r"human\s+verification|verificaci[oó]n\s+humana|v[eé]rification\s+humaine|verifica\s+umana|verifica[cç][aã]o\s+humana|"
             r"(?:fix|solve|solucionar)\s+(?:the|this|it|el)?\s*(?:issue|problem|problema|error)|complete\s+(?:these|the)\s+(?:verification\s+)?steps",
    "path": r"\b(?:file|document|folder)\s+path\b|\bruta\s+(?:del?\s+)?(?:l\s+)?(?:archivo|documento|fichero)\b|\bchemin\s+(?:du|d.acc[eè]s)\b|\b(?:datei)?pfad\b|\bpercorso\s+(?:del\s+)?file\b|\bcaminho\s+do\s+(?:arquivo|ficheiro)\b",
}.items()}
_COPIES = re.compile(r"clipboard\s*\.\s*write|clipboard['\"]\s*\]|execCommand\s*\(\s*['\"](?:copy|cut)|clipboardData|ClipboardItem\s*\(|data-clipboard-text")
# a command that the reader sees on the page, as the documentation of a tool shows it
_SHOWN = re.compile(r"(?i)\b(?:brew|apt(?:-get)?|dnf|yum|npm|npx|pnpm|yarn|pip3?|docker|git|cargo|winget|choco|scoop|kubectl|helm|snap|conda|gem|go)\s+"
                    r"(?:install|add|run|clone|pull|get|update|apply|i|create|tap)\b|\b(?:curl|wget|irm|iwr)\b[^\n<]{0,120}https://[\w.-]+")
_AUTHORIZE = re.compile(r"(?i)https://login\.(?:microsoftonline|windows|live)\.(?:com|net)/[^\"'\s<>`]{0,200}?authorize\b[^\"'\s<>`]{0,1500}")
_BACK_HOME = re.compile(r"(?i)redirect_uri=(?:https?(?::|%3a)(?:/|%2f){2}(?:localhost|127\.0\.0\.1)|https(?::|%3a)(?:/|%2f){2}login\.(?:microsoftonline|live|windows)\.(?:com|net)(?:/|%2f)[^&]{0,60}(?:nativeclient|oauth20_desktop))")
_GIVE_URL = re.compile(r"(?i)\b(?:paste|pegu?[ae]r?|collez|einf[uü]gen|incolla|cole|copy|copi[ae]r?|copiez|drag|arrastr[ae]r?)\b.{0,100}\b(?:url|link|address|enlace|direcci[oó]n|adresse|lien|indirizzo|localhost)\b|\blocalhost\b.{0,80}\b(?:paste|pegu?[ae])")


def _hit(rule: str, severity: str, detail: str, evidence: str, attack: str) -> dict[str, str]:
    return {"rule": rule, "severity": severity, "detail": detail, "evidence": evidence[:400], "attack": attack}


def _opened(script: str) -> dict[str, str]:
    runs = re.search(r"(?i)do\s+shell\s+script|run\s+script|display\s+dialog", script)
    return _hit("html_applescript_link", "high" if runs else "medium", "a link opens the Script Editor of macOS with a script already written"
                + (": the reader only has to press Run, and the Terminal warns of nothing" if runs else ""), script, "T1204.001")


def _together(text: str) -> dict[str, re.Match[str]]:
    """The steps that are said close to each other: instructions are a list, and a long page may speak of everything somewhere."""
    marks = {k: [m for _, m in zip(range(60), rx.finditer(text))] for k, rx in STEPS.items()}
    best: dict[str, re.Match[str]] = {}
    for start in ("run", "winx", "terminal", "explorer", "console"):
        for m in marks[start]:
            near = {k: x for k, ms in marks.items() if (x := next((x for x in ms if abs(x.start() - m.start()) <= NEAR), None))}
            if len(near) > len(best):
                best = near
    return best


def read(text: str, code: str = "", commands: list[str] | None = None) -> list[dict[str, str]]:
    """What a page tells the reader to do. ``text``: what it shows; ``code``: its source; ``commands``: what its buttons copy."""
    text = text[:400_000]
    found = _together(text)
    verdicts = [judge(c)[0] for c in commands or []]
    bad, copies = "high" in verdicts, bool(commands) or bool(_COPIES.search(code))
    said = " … ".join(m.group(0)[:80] for k, m in found.items() if k in ("run", "winx", "terminal", "explorer", "bar", "console", "editor", "paste"))
    out = []
    if "explorer" in found and ("bar" in found or "path" in found) and ("paste" in found or "path" in found):
        # a help page also says "paste this path in the address bar": what makes it a trap is that the page itself puts something there
        if bad or copies and ("human" in found or "path" in found and "paste" in found):
            out.append(_hit("html_filefix", "high", "tells the reader to paste something in the address bar of the File Explorer, which runs commands (FileFix)", said, "T1204.004"))
        elif copies and (not commands or "medium" in verdicts):
            out.append(_hit("html_paste_instructions", "low", "copies something and tells the reader to paste it in the File Explorer, which also runs commands", said, "T1204.004"))
    where = next((k for k in ("run", "winx", "terminal") if k in found), "")
    if where and ("paste" in found or "human" in found) and not out:
        ordinary = where == "terminal" and "human" not in found and not bad and _SHOWN.search(text)
        name = {"run": "the Run box (ClickFix)", "winx": "a console from the menu of Windows + X (TerminalFix)", "terminal": "a terminal (ClickFix)"}[where]
        out.append(_hit("html_paste_instructions" if ordinary else "html_clickfix", ("medium" if _INSTALLER.search(text) or "medium" in verdicts else "low") if ordinary else "high", f"tells the reader to open {name} and paste something"
                        + (": it reads like the instructions to install a tool" if ordinary else ""), said, "T1204.004"))
    if "console" in found and "paste" in found and "human" in found and not out:
        out.append(_hit("html_clickfix", "high", "tells the reader to paste code in the console of the browser, to prove that they are human", said, "T1204.004"))
    for m in list(_AS_LINK.finditer(_html.unescape(code)))[:MAX_ITEMS]:
        if script := applescript(m.group(0)):
            out.append(_opened(script))
    source = _html.unescape(code).replace("\\/", "/").replace("\\u0026", "&")
    for m in _AUTHORIZE.finditer(source):
        back = _BACK_HOME.search(m.group(0))
        asks = _GIVE_URL.search(text) or _GIVE_URL.search(" ".join(re.findall(r"placeholder\s*=\s*[\"']([^\"']{3,200})", source)))
        if back and re.search(r"response_type=[^&]*code", m.group(0), re.I) and asks:
            out.append(_hit("html_consentfix", "high", "sends the reader to a real sign-in of Microsoft and asks for the address it ends in: it carries the code that opens the account, "
                            "without password or second factor (ConsentFix)", f"{asks.group(0)[:120]} · {m.group(0)[:260]}", "T1528"))
            break
    return out


# --- what the buttons copy -----------------------------------------------------------------------------------------------------------

class _Ids(HTMLParser):
    """The text of each element with an id, the attributes that hold a text to copy, and the handlers."""

    VOID = {"input", "br", "img", "meta", "link", "hr", "source", "area", "base", "col", "embed", "track", "wbr"}

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.open: list[tuple[str, str]] = []
        self.texts: dict[str, list[str]] = {}
        self.values: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k: v or "" for k, v in attrs}
        name = a.get("id", "")
        if name and len(self.texts) < 400:
            self.texts.setdefault(name, [])
            if a.get("value"):
                self.texts[name].append(a["value"])
        for k, v in a.items():
            if k.startswith("data-") and 8 <= len(v) <= MAX_COMMAND and len(self.values) < 400:
                self.values.append(v)
            elif k in ("href", "action", "src") and v.lstrip()[:12].lower() == "applescript:" and len(self.links) < MAX_ITEMS:
                self.links.append(v)
        if tag not in self.VOID and len(self.open) < 400:
            self.open.append((tag, name))

    def handle_endtag(self, tag: str) -> None:
        for i in range(len(self.open) - 1, max(-1, len(self.open) - 40), -1):
            if self.open[i][0] == tag:
                del self.open[i:]
                return

    def handle_data(self, data: str) -> None:
        if self.open and self.open[-1][0] in ("script", "style"):
            return
        for name in {n for _, n in self.open[-30:] if n}:
            if name in self.texts:
                self.texts[name].append(data)


def page(markup: str) -> dict[str, Any]:
    """{commands, scripts, stages}: what the buttons of a page copy (``commands``, every one), the scripts of its ``applescript:`` links,
    and the ones that deserve an analysis of their own as ``decoded_stages``."""
    markup = markup[:MAX_CODE * 2]
    low = markup.lower()
    out: dict[str, Any] = {"commands": [], "scripts": [], "stages": []}
    if not any(w in low for w in ("clipboard", "execcommand", "applescript:", "applescript%3a", "data-")):
        return out
    ids = _Ids()
    try:
        ids.feed(markup)
        ids.close()
    except Exception:  # noqa: BLE001  (a broken page still gives what was read)
        pass
    commands: list[tuple[str, tuple[str, ...]]] = [(v, ("attribute of the page",)) for v in ids.values[:200] if judge(v)[0] == "high"]
    scripts: list[tuple[str, tuple[str, ...]]] = [(applescript(u), ("link of the page", "URL-decoded")) for u in ids.links]
    if any(w in low for w in ("clipboard", "execcommand", "applescript")):
        got = _follow(markup, {k: "".join(v).strip()[:MAX_COMMAND] for k, v in ids.texts.items()})
        commands += got[0]
        scripts += got[1]
        if not scripts:                                                   # written whole in the source, in code that was not followed
            scripts += [(applescript(_html.unescape(m.group(0))), ("link in the page", "URL-decoded")) for m in _AS_LINK.finditer(markup)][:MAX_ITEMS]
    seen: set[str] = set()
    for key, items in (("commands", commands), ("scripts", scripts)):
        for text, recipe in items:
            norm = text.strip()
            if not norm or norm in seen or len(out[key]) >= MAX_ITEMS:
                continue
            seen.add(norm)
            out[key].append(norm)
            if key == "scripts" or judge(norm)[0] == "high":
                out["stages"].append({"recipe": [*recipe, "opened in the Script Editor" if key == "scripts" else "copied for the reader to paste"], "text": norm,
                                      "sink": "applescript: link" if key == "scripts" else "clipboard", "resolved": True, "ext": ".applescript" if key == "scripts" else extension(norm)})
    return out


def _follow(markup: str, texts: dict[str, str]) -> tuple[list[tuple[str, tuple[str, ...]]], list[tuple[str, tuple[str, ...]]]]:
    """The scripts of the page together, as the browser has them, with its handlers called and its elements' texts at hand."""
    from .parsers import javascript
    from .resolve import js_eval, page_tree
    blocks = [m[1] for m in javascript._SCRIPT_TAG.findall(markup) if m[1].strip() and not re.search(r"(?i)type\s*=\s*[\"']?(?:application/(?:ld\+)?json|text/template|importmap)", m[0])]
    calls = [_html.unescape(h[1:-1]) for h in javascript._HANDLER.findall(markup)] + [_html.unescape(x) for x in javascript._JS_LINK.findall(markup)]
    clicks = [f"document.addEventListener('click', function(event) {{ {c}\n }});" for c in dict.fromkeys(calls)][:MAX_ITEMS]
    whole = "\n;\n".join([*blocks, *clicks])
    if not whole.strip() or len(whole) > MAX_CODE:
        return [], []
    ways = [whole] if len(blocks) < 2 else [whole, *("\n;\n".join([b, *clicks]) for b in blocks[:20] if re.search(r"(?i)clipboard|execCommand|applescript", b))]
    for code in ways:                                                     # a block with an error must not hide the others
        try:
            s = js_eval.resolve(code, "page", elements=texts, page=page_tree.Page(markup))
        except Exception:  # noqa: BLE001  (an extra: the rest of the analysis stands)
            continue
        copied, opened = getattr(s, "copied", []), getattr(s, "opened", [])
        if copied or opened:
            return copied, opened
    return [], []


def findings(got: dict[str, Any], location: str) -> list[dict[str, str]]:
    """What the page copies or opens, judged by itself."""
    out = []
    for c in got["commands"]:
        level, why = judge(c)
        if level == "high":
            out.append(_hit("html_copied_command", "high", f"a button of the page copies a command that {'; '.join(why[:3])}", c, "T1204.004") | {"location": location})
    out += [_opened(s) | {"location": location} for s in got["scripts"]]
    return out[:MAX_ITEMS]
