"""Time-based one-time codes (RFC 6238: SHA-1, 6 digits, 30 s — what every authenticator app reads)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time
from urllib.parse import quote

STEP = 30
WINDOW = 1                # one step before / after: clocks that differ a little


def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode("ascii")


def code_at(secret: str, step: int) -> str:
    h = hmac.new(base64.b32decode(secret), step.to_bytes(8, "big"), hashlib.sha1).digest()
    o = h[-1] & 15
    return f"{(int.from_bytes(h[o:o + 4], 'big') & 0x7FFFFFFF) % 1_000_000:06d}"


def match(secret: str, code: str, after: int = 0, now: float | None = None) -> int:
    """The time step the code belongs to, 0 if it is wrong. A step up to ``after`` was already used."""
    code = "".join(c for c in str(code)[:20] if c.isdigit())
    if len(code) != 6:
        return 0
    cur, found = int((time.time() if now is None else now) // STEP), 0
    for s in range(cur - WINDOW, cur + WINDOW + 1):
        if hmac.compare_digest(code_at(secret, s), code) and s > after:
            found = s
    return found


def uri(secret: str, user: str, host: str) -> str:
    label = quote(f"DocuTraceX ({host}):{user}", safe="")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(f'DocuTraceX ({host})', safe='')}"


def qr_svg(text: str) -> str:
    """The QR of a text as an SVG (dark on white, with its quiet zone)."""
    from .vendor.qrcodegen import QrCode
    q = QrCode.encode_text(text, QrCode.Ecc.MEDIUM)
    n, b = q.get_size(), 4
    d = "".join(f"M{x + b},{y + b}h1v1h-1z" for y in range(n) for x in range(n) if q.get_module(x, y))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {n + 2 * b} {n + 2 * b}" shape-rendering="crispEdges">'
            f'<rect width="100%" height="100%" fill="#fff"/><path d="{d}" fill="#000"/></svg>')
