#!/usr/bin/env python3
"""Sign a version of DocuTraceX, so installations accept it (``update.py``, ``PUBLIC_KEY``).

For the author, on their own machine; needs ``cryptography`` (the portable Python has it).
The private key never goes into the repository, GitHub or a CI job: that is what makes the signature
worth something when an account is stolen.

Once::

    python scripts/sign_release.py keygen --key D:\\keys\\docutracex-release.pem
        # asks for a password; prints the public key: put it in update.py (PUBLIC_KEY)

For each version, after merging, on an up-to-date ``main``::

    python scripts/sign_release.py sign --key D:\\keys\\docutracex-release.pem
        # writes dist/MANIFEST.sha256 and .sig, and prints the command that publishes them

Until a version is signed, installations say "not signed yet" and keep the one they have.
"""

from __future__ import annotations

import argparse
import getpass
import io
import os
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import update  # noqa: E402


def keygen(path: Path, password: bytes) -> str:
    from cryptography.hazmat.primitives import serialization as ser
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if path.exists():
        raise SystemExit(f"{path} already exists: not overwritten")
    if ROOT in path.resolve().parents:
        raise SystemExit("Keep the private key outside the repository")
    if len(password) < 12:
        raise SystemExit("The password of the key needs at least 12 characters")
    k = Ed25519PrivateKey.generate()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.BestAvailableEncryption(password)))
    return k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def sign(path: Path, password: bytes, source: bytes, out: Path) -> str:
    """``source``: the ZIP of the commit (``git archive``), as GitHub serves it."""
    from cryptography.hazmat.primitives import serialization as ser
    k = ser.load_pem_private_key(path.read_bytes(), password)
    public = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw)
    if update.PUBLIC_KEY and public.hex() != update.PUBLIC_KEY.lower():
        raise SystemExit("This key is not the one in update.py (PUBLIC_KEY)")
    zf = zipfile.ZipFile(io.BytesIO(source))
    version = next(zf.read(n).decode().strip() for n in zf.namelist() if n.count("/") == 1 and n.endswith("/VERSION"))
    listed = update.manifest_of(zf, version)
    sig = k.sign(listed)
    assert update.signature_ok(public, listed, sig)          # what the installations will run
    out.mkdir(parents=True, exist_ok=True)
    (out / update.MANIFEST).write_bytes(listed)
    (out / f"{update.MANIFEST}.sig").write_bytes(sig)
    return version


def main() -> int:
    ap = argparse.ArgumentParser(description="Sign a version of DocuTraceX.")
    ap.add_argument("cmd", choices=("keygen", "sign"))
    ap.add_argument("--key", required=True, type=Path, help="the private key (outside the repository)")
    ap.add_argument("--rev", default="HEAD", help="commit to sign (default HEAD)")
    a = ap.parse_args()
    pw = getpass.getpass("Password of the key: ").encode()
    if a.cmd == "keygen":
        if pw != getpass.getpass("Repeat it: ").encode():
            print("The two passwords differ.")
            return 1
        print(f'Public key, for update.py:\n\nPUBLIC_KEY = "{keygen(a.key, pw)}"\n\n'
              "Keep a copy of the private key offline: without it no version can be signed again.")
        return 0
    src = subprocess.run(["git", "-c", "core.autocrlf=false", "archive", "--format=zip", "--prefix=DocuTraceX/", a.rev], cwd=ROOT, check=True,
                         capture_output=True).stdout
    v = sign(a.key, pw, src, ROOT / "dist")
    commit = subprocess.run(["git", "rev-parse", a.rev], cwd=ROOT, check=True, capture_output=True, text=True).stdout.strip()
    print(f"Version {v} ({commit[:10]}) signed. Publish it:\n\n"
          f"gh release create v{v} --target {commit} --title {v} --notes \"See CHANGELOG.md\" "
          f"dist/{update.MANIFEST} dist/{update.MANIFEST}.sig")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
