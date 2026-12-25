"""Windows APIs and what they are used for, read from capa's rules (Mandiant, Apache-2.0): each rule names the APIs
of a behaviour and files it under a namespace (``collection/keylog``, ``host-interaction/process/dump``…). The Code
tab scores functions with them, next to its own short list, so that list stays current without a release.

The rules are downloaded from GitHub into ``tools/capa-apis/apis.json`` (only the API names and their categories
are kept) and refreshed in the background when older than 7 days. They are not the rules capa itself runs, which
stay at the version of the installed capa. Nothing about a sample is ever sent. Without the file, the rules
installed with capa are read; without them, the built-in list alone is used.
"""

from __future__ import annotations

import io
import json
import re
import threading
import time
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

from .config import settings
from .logging_config import get_logger

log = get_logger(__name__)

ZIP_URL = "https://codeload.github.com/mandiant/capa-rules/zip/refs/heads/master"
SITE = "https://github.com/mandiant/capa-rules"
FILENAME = "apis.json"
MAX_AGE = 7 * 86400
MIN_APIS = 300
MAX_ZIP = 64 * 1024 * 1024

# namespace (or its start) → category of the Code tab. What is not here says little of a function (windows, mutexes,
# consoles, memory…); the longest start wins
NAMESPACES = {
    "anti-analysis/anti-debugging/debugger-detection": "antianalysis",
    "anti-analysis/anti-debugging/debugger-evasion": "antianalysis",
    "anti-analysis/anti-forensic/clear-logs": "antianalysis",
    "anti-analysis/anti-forensic/timestomp": "antianalysis",
    "collection/credentials": "credentials",
    "collection/keylog": "capture",
    "collection/microphone": "capture",
    "collection/screenshot": "capture",
    "collection/webcam": "capture",
    "communication/dns": "network",
    "communication/ftp": "network",
    "communication/http": "network",
    "communication/icmp": "network",
    "communication/socket": "network",
    "communication/tcp": "network",
    "data-manipulation/compression": "transform",
    "data-manipulation/encoding": "transform",
    "data-manipulation/encryption": "crypto",
    "data-manipulation/encryption/dpapi": "credentials",
    "data-manipulation/hashing": "crypto",
    "host-interaction/accounts": "recon",
    "host-interaction/clipboard": "capture",
    "host-interaction/file-system/copy": "files",
    "host-interaction/file-system/delete": "files",
    "host-interaction/file-system/files/list": "files",
    "host-interaction/file-system/move": "files",
    "host-interaction/file-system/write": "files",
    "host-interaction/hardware/firmware": "recon",
    "host-interaction/hardware/storage": "recon",
    "host-interaction/network": "recon",
    "host-interaction/os/hostname": "recon",
    "host-interaction/os/info": "recon",
    "host-interaction/process/create": "exec",
    "host-interaction/process/dump": "credentials",
    "host-interaction/process/inject": "process",
    "host-interaction/process/list": "recon",
    "host-interaction/process/modify": "privileges",
    "host-interaction/process/modules/list": "recon",
    "host-interaction/registry/create": "persistence",
    "host-interaction/service/create": "persistence",
    "host-interaction/service/list": "recon",
    "host-interaction/service/modify": "persistence",
    "host-interaction/uac/bypass": "privileges",
    "host-interaction/user": "privileges",
    "load-code/dotnet": "process",
    "persistence/service": "persistence",
}
# APIs that rules use as a piece of something larger and ordinary programs call all the time: alone they say nothing
COMMON = frozenset("""
    allocateandinitializesid attachthreadinput callnexthookex closeclipboard closehandle cocreateinstance connect
    continuedebugevent createcompatiblebitmap createcompatibledc createdc createevent createfile createfilemapping
    createthread deviceiocontrol dragqueryfile duplicatetoken emptyclipboard exitprocess fclose filetimetolocalfiletime
    filetimetosystemtime findclose findwindow fopen fputc fputs fputwc fputws fprintf fwrite _fwrite freeconsole freelibrary
    freesid getcurrentprocess getcurrentthread getcurrentthreadid getdc getdesktopwindow getdevicecaps getenv
    getfileattributes getfiletime getforegroundwindow getkeyboardlayout getkeystate getlasterror getmessage getmodulefilename
    getmodulehandle getmodulehandleex getprocaddress getprocessheap getstartupinfo getstdhandle getsystemdirectory
    getsystemmetrics getsystemtime getsystemtimeasfiletime gettickcount gettickcount64 getwindowdc getwindowtext
    getwindowthreadprocessid globaladdatom addatom globalalloc globallock globalunlock heapalloc heapfree
    initializeprocthreadattributelist inet_pton interlockedexchange isdebuggerpresent iswindowvisible loadlibrary
    loadlibrarya loadlibraryex mapvirtualkey memcpy multibytetowidechar openclipboard openthread outputdebugstring postmessage
    printf putc queryperformancecounter queryperformancefrequency readfile resumethread select sendmessage
    setendoffile setfilepointer setfilepointerex setunhandledexceptionfilter setclipboarddata sleep strcmp strlen
    systemtimetofiletime tlsalloc tlsgetvalue tlssetvalue toascii tounicode unhandledexceptionfilter
    updateprocthreadattribute virtualalloc virtualfree virtualprotect virtualquery vkkeyscan waitforsingleobject
    writefile zwclose ntclose getfilesize wsagetlasterror ioctl fcntl system puts vfprintf dprintf
    atoi createprocess createthreadpoolio createthreadpooltimer createthreadpoolwork evtopenlog evtopensession
    getkeynametext getnumberofeventlogrecords getthreadcontext getusername getusernameex immgetcompositionstring
    immgetcontext immreleasecontext loaduserprofile mapviewoffile ndrasyncclientcall ntopenfile ntsetinformationfile
    ntwritefile openeventlog openprocess registerhotkey remove rpcasyncinitializehandle rpcbindingfromstringbinding
    rpcbindingsetauthinfoex rpcstringbindingcompose sendnotifymessage sethandleinformation setlasterror setprop
    setwindowlong setwindowlongptr shellexecuteex terminateprocess unregisterhotkey vkkeyscanex waitfordebugevent
""".split())
_NS = re.compile(r"^\s+namespace:\s*([\w./-]+)\s*$", re.M)
_API = re.compile(r"^\s*-\s*api:\s*\"?([\w.]+)\"?\s*(?:=.*|#.*)?$", re.M)

_lock = threading.Lock()
_cache: dict[str, Any] = {"mtime": None, "apis": None}


def path() -> Path:
    return settings.tools_dir / "capa-apis" / FILENAME


def _installed_rules() -> Path:
    return settings.tools_dir / "capa-rules"


def bare(name: str) -> str:
    """kernel32.CreateFileW → createfile: how rules and imports are compared."""
    n = name.rsplit(".", 1)[-1]
    if len(n) > 3 and n[-1] in "AW" and (n[-2].islower() or n[-2].isdigit() or n.endswith(("ExA", "ExW"))):
        n = n[:-1]
    return n.lower()


def category_of(namespace: str) -> str:
    parts = namespace.split("/")
    while parts:
        if (c := NAMESPACES.get("/".join(parts))):
            return c
        parts.pop()
    return ""


def parse(rules: list[str]) -> dict[str, list[str]]:
    """{api: [categories]} of the rules' text. Read line by line: the application has no YAML reader."""
    out: dict[str, set[str]] = {}
    for text in rules:
        m = _NS.search(text)
        cat = category_of(m.group(1)) if m else ""
        if not cat:
            continue
        for api in _API.findall(text):
            a = bare(api)
            if len(a) > 3 and a not in COMMON:
                out.setdefault(a, set()).add(cat)
    return {a: sorted(c) for a, c in sorted(out.items())}


def _usable(d: Any) -> bool:
    return isinstance(d, dict) and len(d) >= MIN_APIS and all(
        isinstance(a, str) and isinstance(c, list) and all(isinstance(x, str) for x in c) for a, c in d.items())


def apis() -> dict[str, list[str]]:
    """The catalogue: the weekly copy, else the rules installed with capa, else empty."""
    p = path()
    try:
        mark: Any = (str(p), p.stat().st_mtime)
    except OSError:
        d = _installed_rules()
        mark = (str(d), d.is_dir())
    with _lock:
        if _cache["mtime"] != mark:
            got: Any = {}
            try:
                if p.is_file():
                    got = json.loads(p.read_text(encoding="utf-8"))
                if not _usable(got) and _installed_rules().is_dir():
                    got = parse([f.read_text(encoding="utf-8", errors="replace")
                                 for f in _installed_rules().rglob("*.yml")])
            except (OSError, ValueError) as exc:
                log.warning("API catalogue unreadable: %s", exc)
            _cache.update(mtime=mark, apis=got if _usable(got) else {})
        return _cache["apis"]


def categories(api: str) -> list[str]:
    return apis().get(bare(api), [])


def status() -> dict[str, Any]:
    d, p = apis(), path()
    weekly = bool(d) and p.is_file()
    return {"source": "capa-rules" if weekly else "installed" if d else "builtin", "apis": len(d),
            "updated": time.strftime("%Y-%m-%d", time.localtime(p.stat().st_mtime)) if weekly else None, "url": SITE}


def download(timeout: int = 60) -> dict[str, Any]:
    """Fetch the rules and store their APIs. Raises on failure; the old copy is kept."""
    from .mailintel import _routes, _short
    errors = []
    for label, opener in _routes(None):
        req = urllib.request.Request(ZIP_URL, headers={"User-Agent": "DocuTraceX"})
        try:
            with opener.open(req, timeout=timeout) as r:
                body = r.read(MAX_ZIP)
            with zipfile.ZipFile(io.BytesIO(body)) as z:
                rules = [i for i in z.infolist() if i.filename.endswith(".yml") and "/.github/" not in i.filename
                         and i.file_size < 1 << 20]
                got = parse([z.read(i).decode("utf-8", "replace") for i in rules])
            if not _usable(got):
                raise ValueError(f"{len(got)} APIs: looks incomplete")
            p = path()
            p.parent.mkdir(parents=True, exist_ok=True)
            tmp = p.with_suffix(".tmp")
            tmp.write_text(json.dumps(got), encoding="utf-8")
            tmp.replace(p)
            return status()
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{label}: {_short(exc)}")
    raise ConnectionError("; ".join(errors))


def stale() -> bool:
    try:
        return time.time() - path().stat().st_mtime > MAX_AGE
    except OSError:
        return True


def refresh_in_background() -> None:
    if not stale():
        return

    def run() -> None:
        try:
            download()
            log.info("API catalogue (capa rules) updated")
        except Exception as exc:  # noqa: BLE001  (offline: the previous copy or the installed rules)
            log.warning("API catalogue (capa rules) not updated: %s", exc)
    threading.Thread(target=run, name="capa-apis-refresh", daemon=True).start()
