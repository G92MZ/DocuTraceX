"""Upper limit of a request body (ASGI middleware, outside the sign-in gate).

- Uploads (New analysis, Unwrap, quick analysis, Dynamic, YARA rules): ``DOCUTRACEX_MAX_UPLOAD_MB``
  (default 2048; 0 = no limit). They are also refused when they would leave the disk of the cases
  with less than RESERVE free.
- Any other request: MAX_OTHER; the sign-in ones, MAX_SIGN_IN.

Checked on the declared length before reading anything, and on the bytes received for a request
that declares none (or lies).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from typing import Any

from .config import settings

MAX_OTHER = 64 * 1024 * 1024
MAX_SIGN_IN = 64 * 1024
RESERVE = 512 * 1024 * 1024
_UPLOADS = re.compile(r"^/api/(cases/?$|cases/(unwrap|quick)/?$|dynamic/upload/?$|yara/upload/?$)")


def max_upload() -> int:
    """Bytes of the largest upload (0 = no limit)."""
    try:
        return max(0, int(os.environ.get("DOCUTRACEX_MAX_UPLOAD_MB", "2048"))) * 1024 * 1024
    except ValueError:
        return 2048 * 1024 * 1024


def limit_for(path: str) -> int:
    if path.startswith("/api/auth/"):
        return MAX_SIGN_IN
    return max_upload() if _UPLOADS.match(path) else MAX_OTHER


def _no_room(size: int) -> bool:
    """The upload is held twice while it is received: the temporary copy and the case's."""
    for d in {str(settings.cases_dir), tempfile.gettempdir()}:
        try:
            if shutil.disk_usage(d).free - size < RESERVE:
                return True
        except OSError:
            continue
    return False


class _TooLarge(Exception):
    pass


class BodyLimit:
    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope.get("type") != "http" or scope.get("method") in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        limit = limit_for(path)
        declared = next((v for k, v in scope.get("headers") or [] if k == b"content-length"), b"")
        size = int(declared) if declared.isdigit() else 0
        if limit and size > limit:
            await _refuse(send, 413, _too_large(limit))
            return
        if _UPLOADS.match(path) and _no_room(size):
            await _refuse(send, 507, "Not enough free disk space for this file: delete old cases or free some space.")
            return
        seen, over, started = 0, False, False

        async def recv() -> dict:
            nonlocal seen, over
            msg = await receive()
            if msg.get("type") == "http.request":
                seen += len(msg.get("body", b""))
                if limit and seen > limit:
                    over = True
                    raise _TooLarge
            return msg

        async def snd(msg: dict) -> None:
            nonlocal started
            if over and not started:          # the app answers its own error: ours says why
                return
            started = True
            await send(msg)

        try:
            await self.app(scope, recv, snd)
        except _TooLarge:
            pass
        if over and not started:
            await _refuse(send, 413, _too_large(limit))


def _too_large(limit: int) -> str:
    n = f"{limit >> 20} MB" if limit >= 1 << 20 else f"{limit >> 10} KB"
    return f"Too large: the limit is {n}."


async def _refuse(send: Any, code: int, detail: str) -> None:
    raw = json.dumps({"detail": detail, "error": detail}).encode()
    await send({"type": "http.response.start", "status": code,
                "headers": [(b"content-type", b"application/json"), (b"content-length", str(len(raw)).encode()),
                            (b"connection", b"close")]})
    await send({"type": "http.response.body", "body": raw})
