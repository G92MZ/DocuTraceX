"""Small Windows files that act like a shortcut: a double click connects, searches, installs or runs something.

``.rdp`` (Remote Desktop), ``.library-ms`` / ``.searchConnector-ms`` / ``.search-ms`` (Explorer libraries and searches),
``.settingcontent-ms``, ``.scf``, ``.theme``, ``desktop.ini``, ``.appinstaller``, ``.application`` (ClickOnce) and ``.iqy`` (Excel web
query). They are text, few people know them and mail filters let several of them through. Read as text: nothing is opened."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

EXTS = {".rdp": "Remote Desktop connection", ".library-ms": "Explorer library", ".searchconnector-ms": "Explorer search connector",
        ".search-ms": "Explorer saved search", ".settingcontent-ms": "Settings shortcut", ".scf": "Explorer command", ".theme": "Windows theme",
        ".appinstaller": "app installer", ".application": "ClickOnce application", ".iqy": "Excel web query", ".ini": "folder settings"}
_UNC = re.compile(r"\\\\(?!localhost\\|127\.|\?\\|\.\\)([\w.@%-]+)\\")
_REMOTE = re.compile(r"(?i)^(?:https?:|file:/*[^/\\:]+[/\\]|\\\\)")
_PRIVATE = re.compile(r"(?i)^(?:10\.|127\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|localhost$|[\w-]+$|.*\.(?:local|lan|internal|corp|intra)$)")


def handles(name: str) -> bool:
    """Whether this engine reads a file of that name (of the ``.ini`` files only ``desktop.ini``)."""
    low = Path(name).name.lower()
    ext = Path(low).suffix
    return low.endswith("desktop.ini") if ext == ".ini" else ext in EXTS


def _text(data: bytes) -> str:
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    if data[1:2] == b"\0" and data[3:4] == b"\0":
        return data.decode("utf-16-le", "replace")
    return data.decode("utf-8-sig", "replace")


def _unxml(s: str) -> str:
    from html import unescape
    return unescape(re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", s, flags=re.S)).strip()


def _tag(text: str, name: str) -> list[str]:
    return [_unxml(m) for m in re.findall(rf"(?is)<(?:\w+:)?{name}\b[^>]*>(.*?)</(?:\w+:)?{name}\s*>", text)]


def _rdp(text: str) -> dict[str, str]:
    out = {}
    for ln in text.splitlines():
        m = re.match(r"\s*([\w :-]+?):([isb]):(.*)$", ln)
        if m:
            out[m[1].strip().lower()] = m[3].strip()
    return out


def read(path: Path, rel: str, scan: Any) -> dict[str, Any]:
    """``scan(command, loc)`` runs the rules of the scripting engine over a command line."""
    from .shortcut import _finding
    ext = Path(rel.lower()).suffix
    loc = f"file:{rel}"
    item: dict[str, Any] = {"kind": "bait", "file": rel, "label": EXTS.get(ext, ""), "fields": [], "findings": []}
    try:
        text = _text(path.read_bytes()[:2_000_000])
    except OSError as exc:
        item["error"] = str(exc)
        return item
    f, fields = item["findings"], item["fields"]

    def add(rule: str, sev: str, detail: str, ev: str, attack: str) -> None:
        f.append(_finding(rule, sev, detail, loc, ev, attack))

    if ext == ".rdp":
        v = _rdp(text)
        host = re.sub(r":\d+$", "", v.get("full address") or v.get("alternate full address") or "").strip("[]")
        fields += [(k, v[k]) for k in ("full address", "alternate full address", "username", "gatewayhostname", "remoteapplicationname", "remoteapplicationprogram",
                                       "remoteapplicationcmdline", "alternate shell", "drivestoredirect", "devicestoredirect", "redirectclipboard",
                                       "redirectsmartcards", "redirectwebauthn", "signscope") if v.get(k)]
        item["host"] = host
        drives = v.get("drivestoredirect", "")
        outside = bool(host) and not _PRIVATE.match(host)
        shares = [what for what, on in (("the disks", drives and drives.lower() != "dynamicdrives"), ("the clipboard", v.get("redirectclipboard") == "1"),
                                        ("smart cards", v.get("redirectsmartcards") == "1"), ("security keys", v.get("redirectwebauthn") == "1")) if on]
        if outside and "the disks" in shares:
            add("rdp_shares_computer", "high", f"connects to {host} and hands over {', '.join(shares)} of this computer (malicious Remote Desktop file)",
                "\n".join(f"{k}: {x}" for k, x in fields), "T1219")
        elif outside:
            add("rdp_outside_server", "medium", f"Remote Desktop to a server outside the organisation: {host}" + (f", with {', '.join(shares)}" if shares else ""),
                f"full address: {host}", "T1021.001")
        if outside and (v.get("remoteapplicationmode") == "1" or v.get("remoteapplicationprogram")):
            add("rdp_remote_app", "medium", f"shows only one window of the remote computer, called '{v.get('remoteapplicationname', '')}': it looks like a local program",
                v.get("remoteapplicationprogram", "") + " " + v.get("remoteapplicationcmdline", ""), "T1036")
    elif ext in (".library-ms", ".searchconnector-ms", ".search-ms"):
        places = [u for u in _tag(text, "url") + _tag(text, "iconReference") + _tag(text, "imageLink") + re.findall(r'(?i)\bpath="([^"]+)"', text) if u]
        fields += [("location", u) for u in dict.fromkeys(places)]
        far = [u for u in dict.fromkeys(places) if _REMOTE.match(u)]
        if far:
            add("library_remote_location", "high", "shows a folder of another computer as if it were local; just seeing the file sends the user's Windows "
                "credentials (NTLM hash)", "\n".join(far[:6]), "T1187")
    elif ext == ".settingcontent-ms":
        cmds = [c for c in _tag(text, "DeepLink") + _tag(text, "Command") if c]
        fields += [("runs", c) for c in cmds]
        odd = [c for c in cmds if not re.match(r"(?i)^(?:ms-settings:|%windir%\\+system32\\+control\.exe\b(?!.*\.(?:cpl|dll)\b.*\\\\)|shell:)", c)]
        if odd:
            add("settingcontent_command", "high", "a settings shortcut that runs a command", "\n".join(odd[:4]), "T1204.002")
            item["_full_code"] = "\n".join(odd)
            for c in odd[:4]:
                f.extend(scan(c, loc))
    elif ext in (".scf", ".theme", ".ini"):
        keep = {m[1].strip(): m[2].strip() for m in re.finditer(r"(?im)^\s*([\w .]+?)\s*=\s*(.+?)\s*$", text)}
        want = re.compile(r"(?i)^(?:iconfile|iconresource|command|wallpaper|brandimage|imagesrootpath|scrnsave\.exe|logo|folder|target|url)$")
        fields += [(k, x) for k, x in keep.items() if want.match(k)]
        far = [f"{k}={x}" for k, x in keep.items() if _UNC.search(x)]
        if far:
            add("icon_leaks_credentials", "high", "takes an icon or picture from another computer: opening the folder is enough to send the user's Windows "
                "credentials (NTLM hash)", "\n".join(far[:6]), "T1187")
        saver = next((x for k, x in keep.items() if k.lower() == "scrnsave.exe"), "")
        if ext == ".theme" and saver and not re.match(r"(?i)^(?:%systemroot%|%windir%|c:\\windows)\\", saver):
            add("theme_screensaver", "high", "the theme installs a screen saver, which is a program", saver, "T1546.002")
    elif ext == ".appinstaller":
        uris = list(dict.fromkeys(re.findall(r'(?i)\bUri="([^"]+)"', text)))
        who = next(iter(re.findall(r'(?i)\bPublisher="([^"]+)"', text)), "")
        name = next(iter(re.findall(r'(?i)<(?:\w+:)?Main(?:Package|Bundle)\b[^>]*\bName="([^"]+)"', text)), "")
        fields += [("name", name), ("publisher", who)] + [("package", u) for u in uris]
        if uris:
            add("app_installer_remote", "medium", f"installs the application '{name}' from the internet (publisher: {who or 'not given'})",
                "\n".join(uris[:6]), "T1204.002")
    elif ext == ".application":
        base = list(dict.fromkeys(re.findall(r'(?i)<(?:\w+:)?deploymentProvider\b[^>]*\bcodebase="([^"]+)"', text)))
        name = next(iter(re.findall(r'(?i)<(?:\w+:)?description\b[^>]*\bproduct="([^"]+)"', text)), "")
        fields += [("product", name)] + [("installs from", u) for u in base]
        if base:
            add("clickonce_remote", "medium", f"installs and starts the application '{name}' from the internet (ClickOnce)", "\n".join(base[:6]), "T1127.002")
    elif ext == ".iqy":
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        url = next((ln for ln in lines if re.match(r"(?i)^https?://", ln)), "")
        fields += [("asks", url)] if url else []
        if url:
            sp = re.search(r"(?i)/_vti_bin/owssvr\.dll|\.sharepoint\.com/", url)
            add("excel_web_query", "low" if sp else "high", "Excel asks this address for the cells of the sheet" +
                (" (a SharePoint list)" if sp else ", which can come with a command (DDE)"), url, "T1559.002")
    fields[:] = [(k, x) for k, x in fields if x]
    item["_text"] = "\n".join(x for _k, x in fields)
    return item
