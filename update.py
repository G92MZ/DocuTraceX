#!/usr/bin/env python3
"""Self-updater for DocuTraceX.

Checks GitHub for a newer version and, if there is one, downloads the latest
code from the default branch and updates the app files in place — no git
required, using only the Python standard library (works on Windows and Linux).

Your data is preserved: cases (``cases/``), the provisioned portable runtime and
external tools (``tools/``), your YARA rules (``yara/``) and your settings
(``config/``) are never overwritten.

  python update.py            # check, then ask before updating
  python update.py --check    # only check, change nothing
  python update.py --yes      # update without asking

Signed versions: once ``PUBLIC_KEY`` holds the author's key, an update is only applied when
its list of files is signed with it (``scripts/sign_release.py``, outside GitHub) and every
file is the one listed: somebody who takes over the repository cannot send code to the
installations. While it is empty, updates are trusted because they come from the repository.

Private repo? Set a token in the environment first:
  GITHUB_TOKEN=ghp_xxx python update.py
"""
from __future__ import annotations

import argparse
import hashlib
import io
import os
import shutil
import sys
import tempfile
import urllib.request
import zipfile

OWNER = "G92MZ"
REPO = "DocuTraceX"
BRANCH = "main"

# Top-level folders that are NEVER overwritten (your data + expensive runtime).
PROTECTED = {"cases", "tools", "yara", "config"}

# Ed25519 public key (64 hex digits) of whoever signs the versions; "" = not signed yet.
PUBLIC_KEY = ""
MANIFEST = "MANIFEST.sha256"

HERE = os.path.dirname(os.path.abspath(__file__))
TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")


def _request(url: str, accept: str | None = None):
    headers = {"User-Agent": f"{REPO}-updater"}
    if accept:
        headers["Accept"] = accept
    if TOKEN:
        headers["Authorization"] = f"token {TOKEN}"
    return urllib.request.Request(url, headers=headers)


def _get(url: str, accept: str | None = None, timeout: int = 60) -> bytes:
    with urllib.request.urlopen(_request(url, accept), timeout=timeout) as r:
        return r.read()


def local_version() -> str:
    try:
        with open(os.path.join(HERE, "VERSION"), encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return "0.0.0"


def remote_version() -> str:
    # Prefer the GitHub API: it reflects a fresh push immediately, whereas
    # raw.githubusercontent.com serves a CDN-cached copy for a few minutes.
    api = f"https://api.github.com/repos/{OWNER}/{REPO}/contents/VERSION?ref={BRANCH}"
    try:
        return _get(api, accept="application/vnd.github.raw").decode("utf-8", "replace").strip()
    except Exception:  # noqa: BLE001  (rate limit / offline -> fall back to raw)
        raw = f"https://raw.githubusercontent.com/{OWNER}/{REPO}/{BRANCH}/VERSION"
        return _get(raw).decode("utf-8", "replace").strip()


def _vtuple(v: str) -> tuple:
    out = []
    for part in v.strip().lstrip("vV").replace("-", ".").split("."):
        out.append(int(part) if part.isdigit() else 0)
    return tuple(out)


def is_newer(remote: str, local: str) -> bool:
    return _vtuple(remote) > _vtuple(local)


def _download_zip() -> bytes:
    if TOKEN:
        url = f"https://api.github.com/repos/{OWNER}/{REPO}/zipball/{BRANCH}"
    else:
        url = f"https://github.com/{OWNER}/{REPO}/archive/refs/heads/{BRANCH}.zip"
    return _get(url, timeout=180)


# --- signed versions ---------------------------------------------------------------
# Ed25519 verification (RFC 8032) with nothing but the standard library: this program runs on the
# machine's own Python. Only public data goes through it, so it need not be constant-time.
_P = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQ = pow(2, (_P - 1) // 4, _P)


def _add(a: tuple, b: tuple) -> tuple:
    e, f = (a[1] - a[0]) * (b[1] - b[0]) % _P, (a[1] + a[0]) * (b[1] + b[0]) % _P
    g, h = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    x, y, z, t = f - e, h - g, h + g, f + e
    return x * y % _P, z * t % _P, y * z % _P, x * t % _P


def _mul(n: int, q: tuple) -> tuple:
    r = (0, 1, 1, 0)
    while n:
        if n & 1:
            r = _add(r, q)
        q, n = _add(q, q), n >> 1
    return r


def _point(raw: bytes) -> tuple | None:
    y = int.from_bytes(raw, "little")
    sign, y = y >> 255, y & (2 ** 255 - 1)
    if y >= _P:
        return None
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P:
        x = x * _SQ % _P
    if (x * x - x2) % _P or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = _P - x
    return x, y, 1, x * y % _P


def signature_ok(public: bytes, message: bytes, signature: bytes) -> bool:
    if len(public) != 32 or len(signature) != 64:
        return False
    a, r, s = _point(public), _point(signature[:32]), int.from_bytes(signature[32:], "little")
    if a is None or r is None or s >= _L:
        return False
    by = 4 * pow(5, _P - 2, _P) % _P
    base = _point(by.to_bytes(32, "little"))
    k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), "little") % _L
    left, right = _mul(s, base), _add(r, _mul(k, a))
    return (left[0] * right[2] - right[0] * left[2]) % _P == 0 and (left[1] * right[2] - right[1] * left[2]) % _P == 0


def manifest_of(zf: zipfile.ZipFile, version: str) -> bytes:
    """The list that is signed: the version, and the SHA-256 of every file of a source ZIP."""
    rows = sorted((i.filename.split("/", 1)[1], hashlib.sha256(zf.read(i)).hexdigest())
                  for i in zf.infolist() if not i.is_dir())
    return (f"# {REPO} {version}\n" + "".join(f"{h}  {n}\n" for n, h in rows)).encode("utf-8")


def _asset(version: str, name: str) -> bytes:
    return _get(f"https://github.com/{OWNER}/{REPO}/releases/download/v{version}/{name}")


def check_signature(zf: zipfile.ZipFile) -> None:
    """Refuse (RuntimeError) an update that its author did not sign. Nothing to do without a key."""
    if not PUBLIC_KEY:
        return
    version = next((zf.read(n).decode("utf-8").strip() for n in zf.namelist() if n.count("/") == 1 and n.endswith("/VERSION")), "")
    if not version or not is_newer(version, local_version()):
        raise RuntimeError(f"the download holds version {version or '?'}, not a newer one: nothing was changed")
    try:
        listed, sig = _asset(version, MANIFEST), _asset(version, MANIFEST + ".sig")
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"version {version} is not signed yet ({exc}): nothing was changed; try again later") from exc
    if not signature_ok(bytes.fromhex(PUBLIC_KEY), listed, sig):
        raise RuntimeError(f"the signature of version {version} is NOT the author's: nothing was changed")
    if manifest_of(zf, version) != listed:
        raise RuntimeError(f"the files of version {version} are NOT the signed ones: nothing was changed")
    print(f"  Signature of {version}: right")


def apply_update() -> int:
    """Download the latest code and copy it over the install dir. Returns the
    number of files written. Protected data folders are left untouched.

    ``VERSION`` is written LAST and only if every other file was copied: a file
    that cannot be replaced (e.g. ``samples/samples.zip`` open in WinRAR/7-Zip,
    or locked by an antivirus scan) must not leave a half-updated install that
    already claims the new version — the next run would say "up to date" and
    never retry. Locked files are reported and the update can simply be re-run."""
    zf = zipfile.ZipFile(io.BytesIO(_download_zip()))
    names = [n for n in zf.namelist() if n.strip()]
    if not names:
        raise RuntimeError("empty archive")
    check_signature(zf)
    root = names[0].split("/")[0]          # e.g. "DocuTraceX-main" or a commit hash
    tmp = tempfile.mkdtemp(prefix=f"{REPO}_upd_")
    try:
        zf.extractall(tmp)
        src = os.path.join(tmp, root)
        copied = 0
        failed: list[str] = []
        version_src = None
        for dirpath, dirnames, filenames in os.walk(src):
            rel = os.path.relpath(dirpath, src)
            top = "" if rel == "." else rel.split(os.sep)[0]
            if top in PROTECTED:
                dirnames[:] = []
                continue
            dest_dir = HERE if rel == "." else os.path.join(HERE, rel)
            os.makedirs(dest_dir, exist_ok=True)
            for fn in filenames:
                s_path = os.path.join(dirpath, fn)
                if rel == "." and fn == "VERSION":
                    version_src = s_path          # written at the very end
                    continue
                try:
                    shutil.copy2(s_path, os.path.join(dest_dir, fn))
                    copied += 1
                except OSError as exc:
                    failed.append(f"{os.path.join(rel, fn) if rel != '.' else fn}: {exc.strerror or exc}")
        if failed:
            raise RuntimeError(
                f"{len(failed)} file(s) could not be replaced — close any program using them "
                "(an archive viewer, an editor, the running app) and run the update again:\n  "
                + "\n  ".join(failed[:20]))
        if version_src:
            shutil.copy2(version_src, os.path.join(HERE, "VERSION"))
            copied += 1
        return copied
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def _remove_loose_samples() -> list[str]:
    """Since 1.11 the samples ship encrypted in samples/samples.zip (password
    "infected") so antivirus engines leave them alone. Remove the copies that
    older versions shipped unpacked (sample.<ext> and lab/phish_lab.eml);
    ``python scripts/samplegen.py --extract`` brings them back (one folder per type)."""
    base = os.path.join(HERE, "samples")
    if not os.path.isfile(os.path.join(base, "samples.zip")):
        return []
    removed = []
    for fn in sorted(os.listdir(base)) if os.path.isdir(base) else []:
        if fn.startswith("sample.") and os.path.isfile(os.path.join(base, fn)):
            os.remove(os.path.join(base, fn))
            removed.append(fn)
    lab = os.path.join(base, "lab", "phish_lab.eml")
    if os.path.isfile(lab):
        os.remove(lab)
        removed.append("lab/phish_lab.eml")
    # unpacked copies in the old layout (before one folder per type): only our
    # sample files, never anything else you keep there
    for old in _OLD_LAYOUT_DIRS:
        d = os.path.join(base, old)
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            f = os.path.join(d, fn)
            if os.path.isfile(f) and (fn.startswith("sample_") or fn in ("dropper_bundle.zip",)):
                os.remove(f)
                removed.append(f"{old}/{fn}")
        try:
            os.rmdir(d)                       # only if now empty
        except OSError:
            pass
    return removed


# folders the samples were unpacked to before samples.zip had one folder per type
# (c2/ keeps its name but its samples now live in c2/<family>/)
_OLD_LAYOUT_DIRS = ("mail", "ml", "lab", "stego", "encrypted", "nested", "code", "c2")


def _remove_plain_generator() -> bool:
    """The sample generator now ships encrypted (scripts/make_samples.zip):
    remove the plain make_samples.py an older version installed, which antivirus
    engines flag. ``python scripts/samplegen.py --unpack`` writes it again."""
    plain = os.path.join(HERE, "scripts", "make_samples.py")
    if os.path.isfile(plain) and os.path.isfile(os.path.join(HERE, "scripts", "make_samples.zip")):
        try:
            os.remove(plain)
            return True
        except OSError:
            return False
    return False


def main() -> None:
    ap = argparse.ArgumentParser(prog="update.py", description=f"Update {REPO} to the latest version.")
    ap.add_argument("--check", action="store_true", help="only check, do not change anything")
    ap.add_argument("--yes", "-y", action="store_true", help="update without asking")
    args = ap.parse_args()

    # Exit codes (consumed by run.py's auto-update flow):
    #   0 = already up to date, or the user cancelled (nothing changed)
    #   1 = error (could not check, or the update failed)
    #   2 = updated successfully
    loc = local_version()
    try:
        rem = remote_version()
    except Exception as e:  # noqa: BLE001
        print(f"Could not check for updates: {e}", file=sys.stderr)
        sys.exit(1)

    print(f"Installed: {loc}   Latest: {rem}")
    if not is_newer(rem, loc):
        print("Already up to date.")
        return
    if args.check:
        print("An update is available. Run without --check to install.")
        return
    if not args.yes:
        ans = input(f"Update {loc} -> {rem}? [y/N] ").strip().lower()
        if ans not in ("y", "yes", "s", "si", "sí"):
            print("Cancelled.")
            return
    # rev: bhd1Sl5iFX
    try:
        n = apply_update()
    except Exception as e:  # noqa: BLE001
        print(f"Update failed: {e}", file=sys.stderr)
        sys.exit(1)
    # ref: gmzpt
    gone = _remove_loose_samples()
    if gone:
        print(f"Removed {len(gone)} unpacked sample(s): they now live in samples/samples.zip "
              "(password 'infected', one folder per type); unpack with: python scripts/samplegen.py --extract")
    if _remove_plain_generator():
        print("Removed scripts/make_samples.py: the sample generator now ships encrypted in "
              "scripts/make_samples.zip (run it with: python scripts/samplegen.py)")
    print(f"Updated to {rem} ({n} files).")
    sys.exit(2)   # signal "updated" so run.py re-provisions the toolchain


if __name__ == "__main__":
    main()
