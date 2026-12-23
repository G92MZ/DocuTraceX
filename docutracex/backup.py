"""Copy of the configuration: users, settings with their keys, MCP tokens, email rules, audit
trail and the HTTPS certificate with its CA. Not the cases, the tools or the YARA rules.

One file, encrypted with a password of its own (``backupbox.py``). Inside, the secrets that DPAPI ties to
this Windows account are in clear, so it can be restored on another machine; restoring encrypts them again.

From the console (also without the web page: a new machine, a lost admin password)::

    python -m docutracex.backup create  docutracex.dtxbackup
    python -m docutracex.backup restore docutracex.dtxbackup
"""

from __future__ import annotations

import base64
import io
import json
import subprocess
import sys
import time
import zipfile
from pathlib import Path
from typing import Any

from . import __version__, appsettings, secretstore, users
from .appsettings import config_dir
from .certs import TLSError, _only_me, _python
from .logging_config import get_logger

log = get_logger(__name__)
FILES = ("users.json", "settings.json", "mcp_tokens.json", "device.key", "audit.log", "signin_failures.log",
         "tls/ca.crt", "tls/ca.key", "tls/server.crt", "tls/server.key", "tls/tls.json")
RULES = "rules/"                       # own email rules: rules/**/*.yml
MAX_TOTAL = 200 * 1024 * 1024
MIN_PASSWORD = 12


class BackupError(ValueError):
    pass


def _allowed(name: str) -> bool:
    parts = name.split("/")
    return name in FILES or (name.startswith(RULES) and name.endswith((".yml", ".yaml"))
                             and all(p not in ("", ".", "..") and "\\" not in p and ":" not in p for p in parts))


def _map_protected(name: str, raw: bytes, f: Any) -> bytes:
    """The file with ``f`` applied to each secret kept inside it."""
    if name == "settings.json":
        return json.dumps(appsettings.map_protected(json.loads(raw), f), indent=2).encode()
    if name == "users.json":
        data = json.loads(raw)
        for u in (data.get("users") or {}).values():
            if u.get("totp"):
                u["totp"]["secret"] = f(u["totp"].get("secret") or "")
            u.pop("totp_pending", None)
        return json.dumps(data, indent=2, ensure_ascii=False).encode()
    return raw


def _box(what: str, password: str, data: bytes) -> bytes:
    try:
        py = _python()
    except (OSError, subprocess.SubprocessError, TLSError):
        py = None
    if not py:
        raise BackupError("No Python with 'cryptography': run python install.py (the portable Python has it).")
    r = subprocess.run([py, str(Path(__file__).with_name("backupbox.py")), what],
                       input=base64.b64encode(password.encode()) + b"\n" + data, capture_output=True, timeout=180, check=False)
    if r.returncode != 0:
        msg = (r.stderr.decode("utf-8", "replace").strip().splitlines() or ["failed"])[-1]
        raise BackupError(msg[:1].upper() + msg[1:] + "." if r.returncode == 3 else f"The backup failed: {msg}")
    return r.stdout


def create(password: str) -> bytes:
    if len(password or "") < MIN_PASSWORD:
        raise BackupError(f"The password of the backup needs at least {MIN_PASSWORD} characters.")
    root, buf = config_dir(), io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("backup.json", json.dumps({"app": "DocuTraceX", "version": __version__,
                                              "created": time.strftime("%Y-%m-%dT%H:%M:%S%z")}))
        for p in sorted(root.rglob("*")):
            name = p.relative_to(root).as_posix()
            if p.is_file() and not p.is_symlink() and _allowed(name):
                z.writestr(name, _map_protected(name, p.read_bytes(), secretstore.reveal))
    return _box("seal", password, buf.getvalue())


def restore(box: bytes, password: str) -> dict[str, Any]:
    """Put the configuration of the backup in place. The one there is goes to
    ``config/before-restore-<date>/`` first, and everybody has to sign in again."""
    data = _box("open", password, box)
    files: dict[str, bytes] = {}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            info = json.loads(z.read("backup.json"))
            if sum(i.file_size for i in z.infolist()) > MAX_TOTAL:
                raise BackupError("The backup is too large.")
            for i in z.infolist():
                if _allowed(i.filename):
                    files[i.filename] = _map_protected(i.filename, z.read(i), secretstore.protect)
        if users.ADMIN not in json.loads(files["users.json"]).get("users", {}):
            raise BackupError("The backup has no admin user: nothing was changed.")
    except (KeyError, ValueError, zipfile.BadZipFile) as exc:
        if isinstance(exc, BackupError):
            raise
        raise BackupError("The backup is not complete: nothing was changed.") from exc
    root = config_dir()
    aside = root / time.strftime("before-restore-%Y%m%d-%H%M%S")
    for p in sorted(root.rglob("*")):
        name = p.relative_to(root).as_posix()
        if p.is_file() and not p.is_symlink() and _allowed(name):
            users._write_bytes(aside / name, p.read_bytes())
            if name not in files and not name.startswith(("audit", "signin")):
                p.unlink()                              # what the backup did not have must not mix with it
    for name, raw in files.items():
        users._write_bytes(root / name, raw)
    for d in (root, aside):
        for k in ("tls/ca.key", "tls/server.key"):
            _only_me(d / k)
    users.drop_all_sessions()
    log.info("configuration restored from a backup of %s (%s)", info.get("created"), info.get("version"))
    return {"created": info.get("created", ""), "version": info.get("version", ""), "files": len(files), "previous": aside.name}


def main(argv: list[str] | None = None) -> int:
    import argparse
    import getpass
    ap = argparse.ArgumentParser(prog="python -m docutracex.backup", description="Backup of DocuTraceX's configuration.")
    ap.add_argument("cmd", choices=("create", "restore"))
    ap.add_argument("file", type=Path)
    a = ap.parse_args(argv)
    pw = getpass.getpass("Password of the backup: ")
    try:
        if a.cmd == "create":
            if a.file.exists():
                raise BackupError(f"{a.file} already exists.")
            if pw != getpass.getpass("Repeat it: "):
                raise BackupError("The two passwords differ.")
            users._write_bytes(a.file.resolve(), create(pw))
            print(f"Done: {a.file}. Without its password nobody can open it, you included.")
        else:
            r = restore(a.file.read_bytes(), pw)
            print(f"Restored the configuration of {r['created'][:10]}. The previous one is in config/{r['previous']}. Restart DocuTraceX.")
    except (BackupError, OSError) as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
