"""A case from a text: a command someone was told to paste, a script, the headers of a message, a block of base64.

The text is kept as a file with the extension of what it is, so that it goes through the same analysis as an upload. What it is
comes from the text itself unless the analyst says it. Only base64 and hexadecimal are decoded (one layer: the analysis goes on
from there); nothing else is changed. Nothing is run."""

from __future__ import annotations

import base64
import binascii
import re
import string
from typing import Any

MAX_CHARS = 8 * 1024 * 1024
# kind → (extension, what the page calls it)
KINDS: dict[str, tuple[str, str]] = {
    "batch": (".bat", "Windows command / batch"), "powershell": (".ps1", "PowerShell"), "vbscript": (".vbs", "VBScript"),
    "javascript": (".js", "JavaScript"), "python": (".py", "Python"), "shell": (".sh", "Linux / macOS command"), "applescript": (".applescript", "AppleScript (macOS)"), "php": (".php", "PHP"),
    "html": (".html", "HTML"), "email": (".eml", "E-mail headers or source"), "url": (".txt", "Web address"), "text": (".txt", "Plain text"),
}
_HEADER = re.compile(r"^(?:Received|From|To|Subject|Date|Message-ID|Return-Path|DKIM-Signature|Authentication-Results|MIME-Version|Delivered-To|Reply-To|"
                     r"Content-Type|ARC-[\w-]+|X-[\w-]+):", re.I | re.M)
_WIN_FIRST = re.compile(r"(?i)(?:@?echo\s+off|[\"']?(?:%\w+%\\|[a-z]:\\)?[\w\\ ]{0,260}?\b(?:cmd|powershell|pwsh|mshta|rundll32|regsvr32|certutil|bitsadmin|wmic|schtasks|"
                        r"reg|net1?|netsh|msiexec|wscript|cscript|vssadmin|bcdedit|wevtutil|sc|start|forfiles|conhost|finger|nslookup|taskkill|copy|del|ping|"
                        r"ipconfig|whoami|systeminfo|tasklist|cmdkey|icacls|attrib)(?:\.exe)?\b)")
_NIX_FIRST = re.compile(r"(?:(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:bash|sh|zsh|wget|chmod|chown|crontab|systemctl|osascript|nohup|export|unset|apt|yum|"
                        r"rm|mkdir|cat|dd|launchctl|xattr|open)\s)")
_CUES: dict[str, list[str]] = {
    "powershell": [r"(?i)\$env:", r"(?i)\b(?:Invoke|New|Get|Set|Add|Start|Remove|Out|Import|ConvertTo|ConvertFrom|Write)-[A-Z]\w+", r"\$\w+\s*=", r"(?i)\biex\b|\biwr\b|\birm\b",
                   r"(?i)\[(?:System\.)?(?:Convert|Text\.Encoding|IO\.|Net\.|Reflection|Ref)\b", r"(?i)\bparam\s*\(", r"(?i)\s-(?:eq|ne|like|match|bxor|join|split|replace)\b"],
    "vbscript": [r"(?i)\bCreateObject\s*\(", r"(?im)^[ \t]{0,200}(?:Dim|Set)\s+\w+", r"(?i)\bWScript\.", r"(?i)\bEnd\s+(?:If|Sub|Function)\b", r"(?i)\bOn\s+Error\s+Resume\s+Next\b", r"(?i)\bChrW?\s*\("],
    "javascript": [r"\b(?:var|let|const)\s+[\w$]+\s*=", r"\bfunction\b[ \t]{0,20}[\w$]{0,80}[ \t]{0,20}\(", r"=>", r"\bnew\s+ActiveXObject\b", r"\b(?:document|window|console|JSON)\.", r"===", r"\brequire\s*\("],
    "python": [r"(?m)^[ \t]{0,200}(?:import|from)\s+[\w.]+", r"(?m)^[ \t]{0,200}def\s+\w+\(.*\):", r"(?m)^[ \t]{0,200}(?:if|for|while|try|with)\b.*:\s*$", r"\bprint\(", r"\b(?:exec|eval)\(\s*(?:__import__|base64|zlib|bytes)"],
    "shell": [r"(?m)^#!", r"\$\([^)]*\)", r"\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", r"(?m)^[ \t]{0,200}(?:fi|done|esac)\s*$", r"/(?:etc|tmp|var|usr|dev)/", r"\bcurl\s+-\w*[fsSLko]"],
    "php": [r"<\?php", r"\$_(?:GET|POST|REQUEST|SERVER)\b"],
}
_MAGIC = [(b"MZ", ".exe"), (b"PK\x03\x04", ".zip"), (b"\x7fELF", ".elf"), (b"%PDF", ".pdf"), (b"\xd0\xcf\x11\xe0", ".doc"), (b"{\\rtf", ".rtf"), (b"Rar!", ".rar"),
          (b"7z\xbc\xaf", ".7z"), (b"\x89PNG", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"GIF8", ".gif"), (b"\x1f\x8b", ".gz"), (b"L\0\0\0\x01\x14\x02\0", ".lnk")]


_LOOK = 200_000                      # what a text is shows in its first part
_B64 = string.ascii_letters + string.digits + "+/_-"


class PasteError(ValueError):
    """There is nothing to analyse, or too much."""


_APPLE = re.compile(r"(?i)(?:(?:tell\s+app(?:lication)?\s+[\"']|do\s+shell\s+script\s+[\"'(]|on\s+run\b|use\s+(?:AppleScript|scripting\s+additions)\b)|"
                    r"set\s+\w{1,80}\s+to\s+(?:\(?do\s+shell\s+script|[\"'].{0,4000}\n[\s\S]{0,20000}\bdo\s+shell\s+script))")


def address(text: str) -> str:
    """The web address that a text is, and nothing else; also written so that nobody opens it (``hxxps://facturas[.]example``)."""
    s = text.strip().strip("<>\"'")
    s = re.sub(r"(?i)^h(?:xx|tt|\*\*)p(s?)(?:\[:\]|:)//", r"http\1://", s).replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".")
    return s if re.fullmatch(r"(?i)https?://[^\s/\"'<>|;`]{1,253}(?:[/?#][^\s\"'<>|`]{0,6000})?", s) else ""


def guess(text: str) -> str:
    """What a text is: one of ``KINDS``."""
    head = text.lstrip("\ufeff \t\r\n\v\f")[:_LOOK]
    if re.match(r"(?i)<(?:!doctype\s+html|html|head|body|script|svg|form|iframe|meta|table|div|a)\b", head):
        return "html"
    if head.startswith("<?php"):
        return "php"
    if len(text) < 8000 and address(text):
        return "url"
    if _APPLE.match(head):
        return "applescript"
    first = head.split("\n", 1)[0][:4000]
    if re.match(r"[A-Za-z][\w-]{0,80}:\s", first) or first.startswith("From "):
        top = re.split(r"\r?\n\r?\n", head, maxsplit=1)[0]
        if len(_HEADER.findall(top)) >= 2:
            return "email"
    if _WIN_FIRST.match(first):
        return "batch"
    if _NIX_FIRST.match(first) or (first.startswith("#!") and re.search(r"\b(?:ba|z|da|k)?sh\b", first)):
        return "shell"
    if re.search(r"\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z)?sh\b", head):
        return "shell"
    points = {k: sum(bool(re.search(p, head)) for p in ps) for k, ps in _CUES.items()}
    best = max(points, key=lambda k: points[k])
    if points[best] >= 2 or (points[best] == 1 and best in ("powershell", "vbscript", "php") and len(text) < 2000):
        return best
    if re.match(r"(?i)curl(?:\.exe)?\s", first):
        return "batch" if re.search(r"(?i)curl\.exe|%\w+%|[a-z]:\\", first) else "shell"
    return best if points[best] and "\n" in text and ";" in text else "text"


def _readable(data: bytes) -> str | None:
    """The text of some decoded bytes, or None when they are not a text."""
    if len(data) >= 4 and data[1::2].count(0) > len(data) * 0.4:
        try:
            return data.decode("utf-16-le")
        except UnicodeDecodeError:
            return None
    try:
        t = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return t if not re.search(r"[\x00-\x08\x0e-\x1f]", t) else None


def _decode(text: str) -> tuple[str, bytes] | None:
    """(what it was, bytes) when the whole text is a block of hexadecimal or base64."""
    s = "".join(text.strip().strip("\"'").split())
    hexa = re.sub(r"(?i)\\x|0x|[,;:]", "", s)
    if len(hexa) >= 32 and len(hexa) % 2 == 0 and re.fullmatch(r"[0-9A-Fa-f]+", hexa) and not re.fullmatch(r"[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64}|[0-9A-Fa-f]{128}", s):
        return "hexadecimal", bytes.fromhex(hexa)
    if s[:5].lower() == "data:" and ";base64," in s[:200].lower():
        s = s[s.lower().index(";base64,") + 8:]
    body = s.rstrip("=")
    if len(s) < 24 or len(s) - len(body) > 2 or body.strip(_B64) or not body.strip(string.hexdigits) or not body.strip(string.ascii_lowercase) \
            or not body.strip(string.ascii_uppercase):
        return None
    s = body.replace("-", "+").replace("_", "/")
    if len(s) % 4 == 1:
        return None
    try:
        return "base64", base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None


def to_file(text: str, kind: str = "auto", name: str = "") -> dict[str, Any]:
    """{name, data, info}: the file a pasted text becomes. ``kind``: one of ``KINDS`` or ``auto``."""
    if not text.strip():
        raise PasteError("There is no text to analyse.")
    if len(text) > MAX_CHARS:
        raise PasteError(f"The text is too long ({len(text):,} characters): save it as a file and upload it.")
    if kind != "auto" and kind not in KINDS:
        raise PasteError(f"kind must be auto or one of {', '.join(KINDS)}")
    info: dict[str, Any] = {"kind": kind, "guessed": kind == "auto"}
    data, ext = text.encode("utf-8", "replace"), ""
    if kind == "auto":
        from .lure import applescript
        script = applescript(text.strip().strip("<>\"'"))
        got = ("an applescript: link", script.encode("utf-8", "replace")) if script else _decode(text)
        if script:
            info["kind"] = "applescript"
        if got:
            what, raw = got
            inner = _readable(raw)
            ext = next((e for sign, e in _MAGIC if raw.startswith(sign)), "")
            if script:
                info["decoded"], data = what, raw
            elif ext or inner is not None:
                info["decoded"] = what
                data = raw if ext else (inner or "").encode("utf-8")
                info["kind"] = "file" if ext else guess(inner or "")
        if "decoded" not in info:
            info["kind"] = guess(text)
    ext = ext or KINDS[info["kind"]][0]
    if info["kind"] == "url" and (link := address(text)):
        info["url"] = link                             # nothing visits it: the page offers to
    info["label"] = f"file ({ext})" if info["kind"] == "file" else KINDS[info["kind"]][1]
    base = re.sub(r"[\x00-\x1f\\/:*?\"<>|]+", "_", name).strip(" .")[:120] or "pasted"
    return {"name": base if base.lower().endswith(ext) else base + ext, "data": data, "info": info}
