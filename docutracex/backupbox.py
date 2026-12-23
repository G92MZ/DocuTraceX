"""Encrypt / decrypt a backup with a password (run by ``backup.py`` on the portable Python, which has
``cryptography``). The password comes in the first line of standard input, the data after it.

Format: ``DTXBK1`` + scrypt salt (16) + nonce (12) + AES-256-GCM. The header is authenticated too:
a file altered in any way is refused, as is a wrong password (both look the same).
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys

MAGIC = b"DTXBK1"
_N, _R, _P = 2 ** 17, 8, 1


def _key(password: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(password, salt=salt, n=_N, r=_R, p=_P, dklen=32, maxmem=256 * 1024 * 1024)


def seal(password: bytes, data: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce = os.urandom(16), os.urandom(12)
    head = MAGIC + salt + nonce
    return head + AESGCM(_key(password, salt)).encrypt(nonce, data, head)


def open_(password: bytes, box: bytes) -> bytes:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    if len(box) < 50 or not box.startswith(MAGIC):
        raise ValueError("this is not a DocuTraceX backup")
    head = box[:34]
    try:
        return AESGCM(_key(password, box[6:22])).decrypt(box[22:34], box[34:], head)
    except InvalidTag as exc:
        raise ValueError("wrong password, or the backup is damaged") from exc


if __name__ == "__main__":
    pw = base64.b64decode(sys.stdin.buffer.readline())
    try:
        sys.stdout.buffer.write((seal if sys.argv[1] == "seal" else open_)(pw, sys.stdin.buffer.read()))
    except ValueError as err:
        print(err, file=sys.stderr)
        raise SystemExit(3) from err
