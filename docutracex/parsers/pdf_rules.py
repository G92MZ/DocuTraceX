"""Own rules for PDF documents: what the reader sees and where it leads.

Few PDFs today carry an exploit. Most of the malicious ones are bait: a page with a button that covers it, a sentence asking to
click and a link to a program or to a page that imitates a sign-in. These rules look at that, and at the actions that work
without a click. Nothing is opened nor fetched."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

PROGRAM_EXT = ("exe", "scr", "com", "pif", "msi", "msix", "appx", "appinstaller", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk",
               "url", "jar", "dll", "cpl", "iso", "img", "vhd", "vhdx", "one", "xll", "chm", "apk", "dmg", "pkg", "application", "library-ms",
               "search-ms", "settingcontent-ms", "sct", "reg", "inf")
ARCHIVE_EXT = ("zip", "rar", "7z", "tar", "gz", "cab", "ace", "arj", "uue", "z")
MACRO_EXT = ("docm", "xlsm", "xlsb", "pptm", "dotm", "xltm", "xlam", "ppam")
_ACTIVE_NAMES = {"javascript", "js", "openaction", "aa", "launch", "embeddedfile", "embeddedfiles", "uri", "submitform", "gotor", "gotoe",
                 "richmedia", "xfa", "acroform", "importdata", "objstm", "filespec", "f", "s", "action", "flatedecode", "asciihexdecode"}
# (what the lure says, in the languages that reach the mailbox)
_LURE = re.compile(
    r"(?i)(?:(?:click|tap)\s+(?:here|the (?:button|link)|below|on|to)\b.{0,60}\b(?:view|open|access|download|see|continue|verify|sign|review)|"
    r"\b(?:view|open|download|access|review)\s+(?:the\s+|your\s+|full\s+|secure\s+)*(?:document|file|invoice|message|pdf|statement|attachment)\b|"
    r"this (?:document|file|page) (?:is|has been) (?:protected|encrypted|secured|locked)|(?:unable|failed) to (?:load|display|preview)|"
    r"(?:update|install|open (?:it )?(?:with|in)) (?:your |the )?(?:adobe|acrobat|reader|pdf (?:reader|viewer|plugin))|"
    r"scan (?:the|this) (?:qr|code)|verify (?:you are human|your (?:identity|account|email))|"
    r"(?:haga|haz|hacer)\s+clic\b.{0,60}|pulse?\s+(?:aqu[ií]|el bot[oó]n)|(?:ver|abrir|descargar|consultar)\s+(?:el\s+|la\s+|su\s+|tu\s+)*(?:documento|factura|archivo|mensaje|pdf|adjunto)\b|"
    r"documento (?:est[aá] )?(?:protegido|cifrado|seguro)|no se (?:puede|pudo) (?:cargar|mostrar|visualizar)|escanee? (?:el|este) (?:c[oó]digo|qr)|"
    r"cliquez ici|ouvrir le document|hier klicken|dokument (?:anzeigen|öffnen)|clicca qui|clique aqui|нажмите здесь)")
_QR_OFFICIAL = re.compile(r"(?i)^https?://(?:[\w-]+\.)*(?:agenciatributaria\.gob\.es|aeat\.es|gob\.es|euskadi\.eus|gipuzkoa\.eus|araba\.eus|bizkaia\.eus|"
                          r"batuz\.eus|navarra\.es|gov\.pt|gov\.it|europa\.eu)(?:[:/?]|$)")
_HOSTS = re.compile(r"(?i)^(?:[\w-]+\.)*(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl|is\.gd|cutt\.ly|rebrand\.ly|ow\.ly|rb\.gy|shorturl\.at|tiny\.cc|t\.ly|s\.id|"
                    r"linktr\.ee|workers\.dev|pages\.dev|r2\.dev|web\.app|firebaseapp\.com|firebasestorage\.googleapis\.com|storage\.googleapis\.com|blob\.core\.windows\.net|"
                    r"azurewebsites\.net|web\.core\.windows\.net|herokuapp\.com|netlify\.app|vercel\.app|glitch\.me|weebly\.com|wixsite\.com|"
                    r"sites\.google\.com|forms\.gle|jotform\.com|typeform\.com|canva\.com|notion\.site|gamma\.app|ngrok(?:-free)?\.app|trycloudflare\.com|"
                    r"ipfs\.io|dweb\.link|mediafire\.com|mega\.nz|transfer\.sh|discordapp\.com|dropboxusercontent\.com|4sync\.com)$")


def decoded_name(raw: bytes) -> str:
    """A name without its ``#xx`` escapes."""
    return re.sub(rb"#([0-9A-Fa-f]{2})", lambda m: bytes([int(m[1], 16)]), raw).decode("latin-1", "replace").lstrip("/")


def hidden_names(data: bytes) -> tuple[list[str], int]:
    """(active words written with escapes, how many other names escape plain letters).

    ``/TimesNewRoman#2CBold`` is how the format writes a comma: ordinary. ``/J#61vaScript`` only makes sense to go unseen."""
    active: list[str] = []
    odd = 0
    for m in re.finditer(rb"/[^\s/<>\[\]()%{}]{0,60}#[0-9A-Fa-f]{2}[^\s/<>\[\]()%{}]{0,60}", data):
        name = decoded_name(m[0])
        plain = [h for h in re.findall(rb"#([0-9A-Fa-f]{2})", m[0]) if chr(int(h, 16)).isalnum() and int(h, 16) < 128]
        if name.lower() in _ACTIVE_NAMES and plain:
            active.append(f"{m[0].decode('latin-1')} = /{name}")
        elif len(plain) >= 2 and name.isascii() and name.isalnum():
            odd += 1
    return list(dict.fromkeys(active)), odd


def host_of(url: str) -> str:
    m = re.match(r"(?i)^[a-z][\w+.-]*://(?:[^/@\s]*@)?(\[[0-9a-f:]+\]|[^/:?#\s]+)", url.strip())
    return m[1].lower() if m else ""


def _ext(url: str) -> str:
    path = re.split(r"[?#]", url, maxsplit=1)[0]
    m = re.search(r"/[^/]*\.([A-Za-z0-9-]{1,18})$", path) if "://" in path else re.search(r"\.([A-Za-z0-9-]{1,18})$", path)
    return m[1].lower() if m else ""


def link_kind(url: str) -> tuple[str, str, str] | None:
    """(rule, severity, what) of a link that deserves a word."""
    u = url.strip()
    if re.match(r"(?i)^(?:\\\\|file:/{0,3}\\\\|file:/{4,}|file://(?!localhost/|/)[^/])", u):
        return "pdf_unc_link", "high", "link to a network share: opening it sends the user's Windows credentials (NTLM hash)"
    if re.match(r"(?i)^(?:search-ms|ms-msdt|ms-officecmd|ms-appinstaller|ms-search|ms-excel|ms-word|ms-powerpoint|javascript|vbscript|data):", u):
        return "pdf_protocol_link", "high", "link that opens a program of the computer (protocol handler)"
    if not re.match(r"(?i)^https?://", u):
        return None
    ext, host = _ext(u), host_of(u)
    if ext in PROGRAM_EXT and not (ext == "com" and u.rstrip("/").count("/") == 2):
        return "pdf_program_link", "high", f"link to a program or script (.{ext})"
    if ext in MACRO_EXT:
        return "pdf_program_link", "medium", f"link to a document with macros (.{ext})"
    if ext in ARCHIVE_EXT:
        return "pdf_archive_link", "medium", f"link to a compressed file (.{ext})"
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host) or re.fullmatch(r"0x[0-9a-f]+|\d{8,10}", host):
        return "pdf_ip_link", "medium", "link to a bare IP address"
    if "@" in u.split("://", 1)[1].split("/", 1)[0]:
        return "pdf_deceptive_link", "high", "link with a name before an @: the real site is what follows it"
    if _HOSTS.match(host):
        return "pdf_hosting_link", "low", "link to a shortener or a free hosting service (often abused, often legitimate)"
    return None


def _page_links(path: Path, limit: int = 30) -> tuple[list[dict[str, Any]], list[str]]:
    """The links of the first pages with the part of the page they cover, and the links that open by themselves."""
    from pypdf import PdfReader
    reader = PdfReader(str(path), strict=False)
    if getattr(reader, "is_encrypted", False):
        reader.decrypt("")
    out, auto = [], []

    def target(action: Any) -> str:
        a = action.get_object() if hasattr(action, "get_object") else action
        if not hasattr(a, "get"):
            return ""
        t = a.get("/URI") or a.get("/F") or ""
        t = t.get_object() if hasattr(t, "get_object") else t
        if hasattr(t, "get"):
            t = t.get("/UF") or t.get("/F") or ""
        return str(t)
    root = reader.trailer["/Root"].get_object()
    if root.get("/OpenAction") is not None:
        auto.append(target(root["/OpenAction"]))
    for n, page in enumerate(reader.pages):
        if n >= limit:
            break
        box = page.mediabox
        area = abs(float(box.width) * float(box.height)) or 1.0
        aa = page.get("/AA")
        aa = aa.get_object() if hasattr(aa, "get_object") else aa
        if hasattr(aa, "get") and aa.get("/O") is not None:
            auto.append(target(aa["/O"]))
        annots = page.get("/Annots")
        annots = annots.get_object() if hasattr(annots, "get_object") else annots
        for a in list(annots or [])[:300]:
            try:
                a = a.get_object()
                act = a.get("/A")
                url = target(act) if act is not None else ""
                if not url:
                    continue
                x0, y0, x1, y1 = (float(v) for v in a["/Rect"])
                out.append({"page": n + 1, "url": url, "share": round(min(1.0, abs((x1 - x0) * (y1 - y0)) / area), 3)})
            except Exception:  # noqa: BLE001  (a damaged annotation)
                continue
    return out, [u for u in auto if u]


def analyze(path: Path, pdf_res: dict[str, Any], qr: list[dict[str, Any]], add: Any) -> dict[str, Any]:
    """``add(rule, severity, detail, location, evidence)`` for each finding; returns the links read."""
    try:
        links, auto = _page_links(path)
    except Exception as exc:  # noqa: BLE001  (pypdf gives up on many damaged files)
        links, auto = [], []
        pdf_res.setdefault("links_error", str(exc)[:200])
    urls = list(dict.fromkeys([x["url"] for x in links] + auto))
    seen: dict[str, list[str]] = {}
    what: dict[str, tuple[str, str]] = {}
    for u in urls:
        k = link_kind(u)
        if k:
            seen.setdefault(k[0], []).append(u)
            old = what.get(k[0])
            if not old or (k[1] == "high" and old[0] != "high"):
                what[k[0]] = (k[1], k[2])
    for rule, us in seen.items():
        add(rule, what[rule][0], f"{len(us)} {what[rule][1]}" if len(us) > 1 else what[rule][1], "links", "\n".join(us[:10]))
    outward = [u for u in auto if re.match(r"(?i)^(?:https?|ftp|file):|^\\\\", u)]
    if outward:
        add("pdf_opens_link", "high", "opens a web address by itself, without a click", "OpenAction", "\n".join(outward[:5]))
    text = " ".join(str(pdf_res.get("text_sample") or "").split())
    pages = pdf_res.get("page_count") or 0
    short = 0 < pages <= 3 and len(text) < 1200
    big = max((x for x in links if re.match(r"(?i)^https?:", x["url"])), key=lambda x: x["share"], default=None)
    lure = _LURE.search(text)
    web = [u for u in urls if re.match(r"(?i)^https?:", u)]
    if big and big["share"] >= 0.45 and short:
        add("pdf_page_is_a_link", "high", f"a link covers {int(big['share'] * 100)}% of page {big['page']}: wherever the user clicks, it opens",
            f"page {big['page']}", big["url"])
    if lure and short and web and len({host_of(u) for u in web}) <= 2:
        add("pdf_click_lure", "medium", "a short text that asks to click, and hardly anything else but a link (phishing bait)",
            "text", f"«{lure[0][:120]}»\n" + "\n".join(web[:4]))
    for c in qr:
        t = c.get("text") or ""
        if re.match(r"(?i)^(?:https?://|www\.)", t):
            if _QR_OFFICIAL.match(t):
                sev, why = "info", "points to a public administration (tax QR of an invoice)"
            elif link_kind(t) and link_kind(t)[1] != "low":
                sev, why = "high", link_kind(t)[2].replace("link", "points", 1)
            elif short and (lure or len(text) < 300):
                sev, why = "high", "points to a website, in a page with hardly any text (QR phishing)"
            else:
                sev, why = "low", "points to a website"
            add("qr_code_url", sev, f"{c.get('format', 'QR')} code on page {c.get('page')} {why}", f"page {c.get('page')}", t)
        else:
            add("qr_code", "low", f"{c.get('format', 'QR')} code on page {c.get('page')}", f"page {c.get('page')}", t)
    return {"links": links[:200], "auto": auto[:20]}
