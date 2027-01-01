"""Compiled AppleScript (``.scpt``, ``FasdUAS`` header): what can be read without decompiling it.

A compiled script keeps its literals (text as UTF-16BE or plain bytes) and the commands it sends as
four-character event codes (``syso``/``exec`` is ``do shell script``). Droppers ship them compiled
(often *run-only*, without the source) so the code is not readable as text. This reads the literals
and the commands and writes a **reconstruction**: AppleScript text that states what the script holds
(each literal, and the commands it uses applied to the literals that look like their argument), which
the AppleScript evaluator and the script rules then read. It is not a decompilation: the order and
the concatenations between literals are lost; the reconstruction says so in its first lines.
"""
from __future__ import annotations

import re

MAGIC = b"FasdUAS"
TRAILER = b"\xfa\xde\xde\xad"

# event codes (class + id) and parameter codes → what they are in AppleScript
EVENTS = {
    b"sysoexec": "do shell script",
    b"sysodsct": "run script",
    b"sysodlog": "display dialog",
    b"sysodisA": "display alert",
    b"sysonotf": "display notification",
    b"aevtodoc": "open",
    b"coredosc": "do script",               # Terminal's do script
    b"JonspClp": "set the clipboard to",
    b"JonsgClp": "the clipboard",
    b"earsffdr": "path to",
}
PARAMS = {b"badm": "with administrator privileges", b"htxt": "with hidden answer", b"dtxt": "default answer"}
_CMD = re.compile(r"(?i)(?:^|[\s;|&(])(?:curl|wget|sh|bash|zsh|chmod|osascript|base64|xattr|launchctl|security|"
                  r"dscl|sudo|open|ditto|unzip|mkdir|cp|mv|rm|echo|python3?|perl|nohup|killall|screencapture)\b|"
                  r"https?://|/tmp/|/Users/|~/|\|\s*(?:ba)?sh\b")
_NOISE = re.compile(r"^(?:FasdUAS[\d. ]*|[A-Za-z]{4}|.*\x00.*)$")


def is_compiled(data: bytes) -> bool:
    return data[:7] == MAGIC


JXA_MAGIC = b"JsOsaDAS"


def jxa_source(data: bytes) -> str:
    """The source of a JavaScript for Automation saved as ``.scpt``: a binary property list with the text, between a header and a trailer."""
    if data[:8] != JXA_MAGIC:
        return ""
    import plistlib
    at = data.find(b"bplist00", 8, 64)
    texts: list[str] = []
    for end in range(len(data), max(len(data) - 64, at + 40), -1) if at > 0 else ():
        try:
            got = plistlib.loads(data[at:end], fmt=plistlib.FMT_BINARY)
        except Exception:  # noqa: BLE001  (not its end yet)
            continue
        texts = [v for v in got.values() if isinstance(v, str)] if isinstance(got, dict) else []
        break
    if not texts:                                                          # damaged: its longest run of text
        texts = [m.group(0).decode("latin-1") for m in re.finditer(rb"[\t\r\n\x20-\x7e]{24,}", data[8:])]
        texts += [m.group(0).decode("utf-16-be") for m in re.finditer(rb"(?:\x00[\t\r\n\x20-\x7e]){24,}", data[8:])]
    return max(texts, key=len, default="")


def pushed_away(text: str) -> bool:
    """Code after so many blank lines or spaces that the window of the editor does not show it."""
    blank = 0
    for line in text.splitlines():
        if line.strip():
            if blank >= 40 or len(line) - len(line.lstrip()) >= 200:
                return True
            blank = 0
        else:
            blank += 1
    return re.search(r"(?<![ \t])[ \t]{200}", text) is not None and not text.isspace()


def _literals(data: bytes) -> list[str]:
    out: list[str] = []
    taken: list[tuple[int, int]] = []
    # typed text values: a type code and a big-endian length (``utxt``: UTF-16BE, ``TEXT`` / ``utf8``: bytes)
    for m in re.finditer(rb"(utxt|TEXT|utf8)(.{4})", data, re.DOTALL):
        n = int.from_bytes(m.group(2), "big")
        if not 3 <= n <= len(data) - m.end() or n > 1 << 20:
            continue
        raw = data[m.end():m.end() + n]
        try:
            text = raw.decode("utf-16-be" if m.group(1) == b"utxt" else "utf-8")
        except UnicodeDecodeError:
            continue
        if text.isprintable() or text.replace("\n", "").replace("\r", "").replace("\t", "").isprintable():
            out.append(text)
            taken.append((m.start(), m.end() + n))

    def free(m: re.Match[bytes]) -> bool:
        return not any(a <= m.start() < b or a < m.end() <= b for a, b in taken)
    # other UTF-16BE text: runs of Latin / Cyrillic characters
    for m in re.finditer(rb"(?:[\x00\x01\x04][\x20-\x7e\xa0-\xff]|\x00[\t\n\r]){4,}", data):
        if free(m):
            text = m.group(0).decode("utf-16-be", "replace")
            if text.isprintable():
                out.append(text)
    # plain 8-bit text (older scripts, file names); event and parameter codes are not literals
    codes = [k.decode("latin-1") for k in (*EVENTS, *PARAMS)]
    for m in re.finditer(rb"[\x20-\x7e\t]{6,}", data):
        text = m.group(0).decode("latin-1").strip()
        if free(m) and m.start() > 24 and sum(c.isalpha() for c in text) >= 4 and not any(c in text for c in codes):
            out.append(text)
    typed = set(out[:len(taken)])                 # typed values are literals whatever they look like
    keep = list(dict.fromkeys(t for t in out if t in typed or (len(t.strip()) >= 3 and not _NOISE.match(t))))
    return [t for t in keep if not any(t != u and t in u for u in keep)]


def read(data: bytes) -> dict:
    """``{"commands": [...], "literals": [...], "run_only": bool, "text": reconstruction}``."""
    # class and id are stored side by side, or a few bytes apart
    cmds = list(dict.fromkeys(v for k, v in EVENTS.items()
                              if k in data or re.search(re.escape(k[:4]) + rb".{1,8}" + re.escape(k[4:]), data, re.DOTALL)))
    params = [v for k, v in PARAMS.items() if k in data]
    lits = [s for s in _literals(data[7:]) if not any(s == v or s in k.decode("latin-1") for k, v in EVENTS.items())]
    # a script saved with its source keeps it after the compiled data; run-only ones do not
    run_only = not re.search(rb"(?i)\b(?:end tell|end if|end repeat|set \w+ to)\b", data)
    lines = ["-- compiled AppleScript (FasdUAS): reconstructed by DocuTraceX, not decompiled",
             "-- commands it uses: " + (", ".join(cmds + params) or "none found"),
             "-- literals in the order stored; how they were joined is not recovered"]
    names = []
    for i, s in enumerate(lits[:400], 1):
        name = f"lit{i}"
        names.append((name, s))
        lines.append(f"set {name} to " + _quote(s))
    admin = " with administrator privileges" if "with administrator privileges" in params else ""
    for name, s in names:
        if not _CMD.search(s):
            continue
        if re.search(r"(?i)\bdo shell script\b|\btell application\b|\bdisplay dialog\b", s):
            if "run script" in cmds:
                lines.append(f"run script {name}")       # AppleScript code kept as text
            continue
        if "do shell script" in cmds:
            lines.append(f"do shell script {name}{admin}")
        elif "do script" in cmds:
            lines.append(f"do script {name}")
    if "display dialog" in cmds:
        prompt = next((n for n, s in names if re.search(r"(?i)password|contrase|passwort|mot de passe|"
                                                        r"senha|пароль", s)), None)
        hidden = " with hidden answer" if "with hidden answer" in params else ""
        if prompt or hidden:
            lines.append(f'display dialog {prompt or chr(34) * 2} default answer ""{hidden}')
    return {"commands": cmds + params, "literals": lits, "run_only": run_only, "text": "\n".join(lines) + "\n"}


def _quote(s: str) -> str:
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "\\r").replace("\n", "\\n") + '"'
