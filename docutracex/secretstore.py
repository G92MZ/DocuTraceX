"""Secrets the app has to read back (API keys, proxy password, 2FA secrets) are not written as they are.

- **Windows**: encrypted with DPAPI for the account that runs DocuTraceX: a copy of ``config/`` read on
  another machine, or by another account, does not give them.
- **Elsewhere** there is no equivalent without asking for a password on every start: the files are
  readable by the account only (0600).

``protect`` / ``reveal`` leave alone what they do not recognise, so files of earlier versions work and are
encrypted the next time they are saved.
"""

from __future__ import annotations

import base64
import ctypes
import os

from .logging_config import get_logger

log = get_logger(__name__)
_PREFIX = "dpapi:"
_ENTROPY = b"DocuTraceX config"


def _dpapi(data: bytes, encrypt: bool) -> bytes:
    class Blob(ctypes.Structure):
        _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.c_void_p)]

    def blob(b: bytes) -> tuple[Blob, ctypes.Array]:
        buf = ctypes.create_string_buffer(b, len(b))
        return Blob(len(b), ctypes.cast(buf, ctypes.c_void_p)), buf

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)  # type: ignore[attr-defined]
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    src, _keep1 = blob(data)
    ent, _keep2 = blob(_ENTROPY)
    out = Blob()
    f = crypt32.CryptProtectData if encrypt else crypt32.CryptUnprotectData
    if not f(ctypes.byref(src), None, ctypes.byref(ent), None, None, 0x1, ctypes.byref(out)):       # no UI
        raise OSError(ctypes.get_last_error(), "DPAPI")  # type: ignore[attr-defined]
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        k32.LocalFree(out.pbData)


def protect(value: str) -> str:
    if os.name != "nt" or not value or value.startswith(_PREFIX):
        return value
    try:
        return _PREFIX + base64.b64encode(_dpapi(value.encode("utf-8"), True)).decode("ascii")
    except OSError as exc:
        log.warning("a secret of the settings could not be encrypted: %s", exc)
        return value


def reveal(value: str) -> str:
    """The secret, "" when it was encrypted by another account or machine (it has to be typed again)."""
    if not isinstance(value, str) or not value.startswith(_PREFIX):
        return value
    try:
        return _dpapi(base64.b64decode(value[len(_PREFIX):]), False).decode("utf-8")
    except (OSError, ValueError, AttributeError):
        log.warning("a secret of the settings was encrypted by another account or machine: enter it again")
        return ""
