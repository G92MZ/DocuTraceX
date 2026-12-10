"""Script RATs whose C2 is the URL the script itself talks to: their protocol is a set of
endpoints the script POSTs to (Houdini / H-Worm and WSH RAT: ``/is-ready`` to beacon,
``/is-sending`` / ``/is-recving`` to move files…). The script analyses (JScript, VBScript,
PowerShell) resolve those URLs statically; this reads them from their results and turns
them into a C2 configuration. Nothing is fetched."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

# endpoint → what the RAT does with it (Houdini / H-Worm, WSH RAT)
ENDPOINTS = {"is-ready": "beacon (asks for a command)", "is-sending": "sends a file / screenshot to the C2",
             "is-recving": "receives a file from the C2", "is-enum-path": "lists a folder for the C2",
             "is-enum-driver": "lists the drives for the C2", "is-uploading": "uploads a file to the C2",
             "is-uninstall": "removes itself", "is-ping": "keep-alive"}
FAMILY = "Houdini / WSH RAT (script RAT)"
_MODULES = ("javascript", "vbscript", "powershell", "script", "hta")


def _downloads(x: Any, where: str = "") -> list[tuple[dict[str, Any], str]]:
    out: list[tuple[dict[str, Any], str]] = []
    if isinstance(x, dict):
        name = x.get("origin") or x.get("file") or x.get("name") or where
        for k, v in x.items():
            if k == "downloads" and isinstance(v, list):
                out += [(d, str(name)) for d in v if isinstance(d, dict) and d.get("url")]
            else:
                out += _downloads(v, str(name) if isinstance(name, str) else where)
    elif isinstance(x, list):
        for v in x:
            out += _downloads(v, where)
    return out


def from_downloads(downloads: list[tuple[dict[str, Any], str]]) -> list[dict[str, Any]]:
    """One configuration per C2 (host:port) whose URLs follow the protocol."""
    per: dict[str, dict[str, Any]] = {}
    for d, where in downloads:
        try:
            u = urlsplit(str(d["url"]))
            host, port = u.hostname, u.port
        except ValueError:
            continue
        ep = u.path.strip("/").lower()
        if not host or ep not in ENDPOINTS or "post" not in str(d.get("method") or "").lower():
            continue
        key = f"{host}:{port or (443 if u.scheme == 'https' else 80)}"
        c = per.setdefault(key, {"host": host, "key": key, "endpoints": [], "where": where, "scheme": u.scheme})
        if ep not in c["endpoints"]:
            c["endpoints"].append(ep)
    out = []
    for c in per.values():
        if "is-ready" not in c["endpoints"] and len(c["endpoints"]) < 2:
            continue                                     # one stray URL is not the protocol
        out.append({"family": FAMILY, "kind": "RAT", "confidence": "high",
                    "method": "C2 URLs resolved by the script analysis (POST /" + ", /".join(c["endpoints"]) + ")",
                    "summary": {"C2": [c["key"]], "Protocol": [f"/{e}: {ENDPOINTS[e]}" for e in c["endpoints"]],
                                "Transport": c["scheme"].upper()},
                    "c2": [c["host"]], "fields": {"C2 URL": f"{c['scheme']}://{c['key']}/",
                                                   "endpoints": ", ".join(c["endpoints"])},
                    "_object": c["where"]})
    return out


def extract(case_root: Path | None) -> list[dict[str, Any]]:
    if case_root is None:
        return []
    found: list[tuple[dict[str, Any], str]] = []
    for m in _MODULES:
        p = case_root / "results" / f"{m}.json"
        try:
            found += _downloads(json.loads(p.read_text(encoding="utf-8")))
        except (OSError, ValueError):
            continue
    return from_downloads(found)
