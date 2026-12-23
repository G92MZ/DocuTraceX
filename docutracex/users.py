"""Users, sessions and the MCP tokens (``config/users.json``, ``config/sessions.json``,
``config/mcp_tokens.json`` — all git-ignored, kept across updates).

- **Users**: ``admin`` (manages users) and ordinary users; everyone sees the same
  cases and can use every feature. Passwords are stored as scrypt hashes
  (standard library, salted, no plain text anywhere).
- **First start**: until the admin password is set, the app only shows the
  "set the admin password" screen, which asks for the one-time **setup code**
  printed on the console of the machine that runs it.
- **Sessions**: a random token in an HttpOnly cookie; it expires after
  SESSION_IDLE_HOURS without activity, or SESSION_MAX_DAYS after signing in, and survives restarts.
- **Login throttling**: MAX_FAILURES wrong passwords for one user from one address
  lock that pair out for LOCKOUT_MINUTES (behind a reverse proxy everybody shares the
  address), with higher limits per address and per user name. A browser that signed in
  before is known by a cookie and counts apart: whoever guesses from elsewhere cannot
  lock its user out.
- **Two steps** (optional, per user): a code of an authenticator app after the password
  (``totp.py``), with recovery codes that work once.
- **MCP tokens**: the bearer token MCP over HTTP requires, one per user; only its hash is
  kept. It stops when it is renewed, or its user is disabled or deleted (read by the MCP
  process on every request).

Recovery from the console of the machine (no web access needed)::

    python -m docutracex.users reset-admin            # asks for the new password
    python -m docutracex.users list
    python -m docutracex.users reset-2fa NAME         # lost phone and recovery codes
    python -m docutracex.users mcp-token NAME         # a new MCP token of that user
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path

from . import secretstore, totp
from .appsettings import config_dir

ADMIN = "admin"
ROLES = ("admin", "user")
MIN_PASSWORD = 12            # of a new password; the ones already set keep working
SESSION_IDLE_HOURS = 12
SESSION_MAX_DAYS = 7         # however active: then the password again
MAX_FAILURES = 5
MAX_ADDR_FAILURES = 30       # of one address over every user name
MAX_NAME_FAILURES = 60       # of one user name over every address without a known browser
LOCKOUT_MINUTES = 5
COOKIE = "dtx_session"
DEVICE_COOKIE = "dtx_device"
DEVICE_DAYS = 180
RECOVERY_CODES = 8
_CODE_CHARS = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_NAME = re.compile(r"^[A-Za-z0-9._@-]{2,64}$")
_SCRYPT = {"n": 2 ** 14, "r": 8, "p": 1, "dklen": 32}

_lock = threading.RLock()
_failures: dict[str, list[float]] = {}
_setup_code = ""              # first start: this process's one-time code
_touch_every = 300.0          # write a session's "last seen" at most every 5 minutes


class AuthError(ValueError):
    """A request the user can fix (bad name, short password, unknown user…)."""


# --- storage ------------------------------------------------------------------
def _users_path() -> Path:
    return config_dir() / "users.json"


def _sessions_path() -> Path:
    return config_dir() / "sessions.json"


def _read(p: Path) -> dict:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _write(p: Path, data: dict) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    _write_text(p, json.dumps(data, indent=2, ensure_ascii=False))


def _write_text(p: Path, text: str) -> None:
    _write_bytes(p, text.encode("utf-8"))


def _write_bytes(p: Path, data: bytes) -> None:
    """A secret in a file only the account that runs the app reads."""
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_BINARY", 0), 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    os.replace(tmp, p)


def _users() -> dict[str, dict]:
    return _read(_users_path()).get("users") or {}


def _save_users(users: dict[str, dict]) -> None:
    _write(_users_path(), {"users": users})


# --- passwords ----------------------------------------------------------------
def hash_password(password: str) -> str:
    salt = os.urandom(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt${n}${r}${p}${s}${h}".format(
        n=_SCRYPT["n"], r=_SCRYPT["r"], p=_SCRYPT["p"],
        s=base64.b64encode(salt).decode(), h=base64.b64encode(dk).decode())


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, s, h = stored.split("$")
        if algo != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode("utf-8"), salt=base64.b64decode(s),
                            n=int(n), r=int(r), p=int(p), dklen=len(base64.b64decode(h)))
        return hmac.compare_digest(dk, base64.b64decode(h))
    except (ValueError, TypeError):
        return False


_COMMON = {"password", "passw", "contrasena", "contraseña", "clave", "qwerty", "qwertyuiop", "asdfghjkl", "admin",
           "administrator", "administrador", "letmein", "welcome", "bienvenido", "docutracex", "iloveyou", "abc"}
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def _check_new_password(password: str, name: str = "") -> None:
    if not isinstance(password, str) or len(password) < MIN_PASSWORD:
        raise AuthError(f"The password needs at least {MIN_PASSWORD} characters.")
    if len(password) > 1024:
        raise AuthError("The password is too long.")
    low = password.lower()
    if len(name) >= 4 and name.lower() in low:
        raise AuthError("The password cannot contain the user name.")
    steps = [ord(b) - ord(a) for a, b in zip(password, password[1:])]
    words = {re.sub(r"[^a-zñ]", "", low), re.sub(r"[^a-zñ]", "", low.rstrip("0123456789!@$.,;:_-+*#?% ").translate(_LEET))}
    if len(set(low)) < 5 or max(steps.count(s) for s in (0, 1, -1)) > len(steps) * 0.7 or words & _COMMON:
        raise AuthError("That password is too easy to guess: try a few unrelated words.")


# --- users --------------------------------------------------------------------
def needs_setup() -> bool:
    """True until the admin password has been set (first start)."""
    return ADMIN not in _users()


def setup_code() -> str:
    """The one-time code the first-start screen asks for: only who sees this machine's
    console can become the admin. New on every start, gone once the admin exists."""
    global _setup_code
    with _lock:
        if not _setup_code:
            raw = "".join(secrets.choice(_CODE_CHARS) for _ in range(12))
            _setup_code = "-".join(raw[i:i + 4] for i in range(0, 12, 4))
        return _setup_code


def setup_code_ok(code: str, addr: str = "") -> bool:
    """Compared without case, spaces or dashes; wrong ones count as failed sign-ins."""
    def norm(c: str) -> bytes:
        return re.sub(r"[^A-Z0-9]", "", str(c)[:64].upper()).encode()
    if locked_out(addr):
        return False
    if hmac.compare_digest(norm(code), norm(setup_code())):
        return True
    _fail(_keys(addr, "", None))
    return False


def setup_admin(password: str) -> dict:
    global _setup_code
    with _lock:
        if not needs_setup():
            raise AuthError("The admin password is already set.")
        _check_new_password(password)
        users = _users()
        users[ADMIN] = {"hash": hash_password(password), "role": "admin", "active": True,
                        "created": _now()}
        _save_users(users)
        _setup_code = ""
        return public(ADMIN)


def public(name: str) -> dict:
    u = _users().get(name) or {}
    return {"username": name, "role": u.get("role", "user"), "active": bool(u.get("active", True)),
            "created": u.get("created", ""), "last_login": u.get("last_login", ""), "two_factor": bool(u.get("totp"))}


def list_users() -> list[dict]:
    return [public(n) for n in sorted(_users(), key=lambda n: (n != ADMIN, n.lower()))]


def role(name: str) -> str:
    return (_users().get(name) or {}).get("role", "user")


def create_user(name: str, password: str, user_role: str = "user") -> dict:
    with _lock:
        name = (name or "").strip()
        if not _NAME.match(name):
            raise AuthError("User names are 2–64 letters, digits, dots, dashes, underscores or @.")
        users = _users()
        if name.lower() in {n.lower() for n in users}:
            raise AuthError(f"User {name} already exists.")
        if user_role not in ROLES:
            raise AuthError("Role must be admin or user.")
        _check_new_password(password, name)
        users[name] = {"hash": hash_password(password), "role": user_role, "active": True, "created": _now()}
        _save_users(users)
        return public(name)


def update_user(name: str, *, password: str | None = None, active: bool | None = None,
                user_role: str | None = None) -> dict:
    with _lock:
        users = _users()
        if name not in users:
            raise AuthError(f"Unknown user {name}.")
        u = users[name]
        if password is not None:
            _check_new_password(password, name)
            u["hash"] = hash_password(password)
            drop_user_sessions(name)
        if active is not None:
            if name == ADMIN and not active:
                raise AuthError("The admin account cannot be disabled.")
            u["active"] = bool(active)
            if not active:
                drop_user_sessions(name)
        if user_role is not None:
            if user_role not in ROLES:
                raise AuthError("Role must be admin or user.")
            if name == ADMIN and user_role != "admin":
                raise AuthError("The admin account keeps the admin role.")
            u["role"] = user_role
        _save_users(users)
        return public(name)


def delete_user(name: str) -> None:
    with _lock:
        if name == ADMIN:
            raise AuthError("The admin account cannot be deleted.")
        users = _users()
        if users.pop(name, None) is None:
            raise AuthError(f"Unknown user {name}.")
        _save_users(users)
        drop_user_sessions(name)
        mcp_token_drop(name)


def change_own_password(name: str, current: str, new: str) -> None:
    u = _users().get(name)
    if not u or not check_password(current or "", u.get("hash", "")):
        raise AuthError("The current password is not right.")
    update_user(name, password=new)


# --- login and throttling -----------------------------------------------------
def _keys(addr: str, name: str, device: str | None) -> list[tuple[str, int]]:
    """What this attempt counts against, with the limit of each."""
    if not name:
        return [(f"addr:{addr}", MAX_FAILURES)]           # the setup code
    name = name.lower()[:64]
    known = device_of(device, name)
    if known:
        return [(f"device:{known}", MAX_FAILURES)]
    return [(f"pair:{addr}|{name}", MAX_FAILURES), (f"all:{addr}", MAX_ADDR_FAILURES),
            (f"name:{name}", MAX_NAME_FAILURES)]


def _fail(keys: list[tuple[str, int]]) -> None:
    with _lock:
        for k, _ in keys:
            _failures.setdefault(k, []).append(time.time())


def locked_out(addr: str, name: str = "", device: str | None = None) -> int:
    """Seconds left of a lockout for this attempt (0 = may try)."""
    now, span = time.time(), LOCKOUT_MINUTES * 60
    with _lock:
        for k in [k for k, ts in _failures.items() if not ts or now - ts[-1] >= span]:
            del _failures[k]
        for k, limit in _keys(addr, name, device):
            recent = [t for t in _failures.get(k, []) if now - t < span]
            if recent:
                _failures[k] = recent
            if len(recent) >= limit:
                return int(span - (now - recent[-limit])) + 1
    return 0


_no_user = ""              # a hash nobody's password matches: an unknown name costs the same time


def password_ok(name: str, password: str) -> bool:
    """Asked again to somebody already signed in, before something serious."""
    return check_password((password or "")[:1024], (_users().get(name) or {}).get("hash", ""))


def failed_password(addr: str, name: str) -> None:
    _fail(_keys(addr, name or "-", None))


class CodeNeeded(Exception):
    """The password is right; the user has two-step sign-in and gave no code."""


def authenticate(name: str, password: str, addr: str = "", device: str | None = None, code: str = "") -> str | None:
    """The user name when the password (and the code, for who uses one) is right and the account is active."""
    global _no_user
    if locked_out(addr, name, device):
        return None
    if not _no_user:
        _no_user = hash_password(secrets.token_hex(16))
    u = _users().get(name or "")
    right = check_password((password or "")[:1024], (u or {}).get("hash") or _no_user)
    keys = _keys(addr, name or "-", device)
    if u and right and u.get("active", True) and u.get("totp") and not str(code).strip():
        raise CodeNeeded
    if u and right and u.get("active", True) and totp_check(name, code):
        with _lock:
            _failures.pop(keys[0][0], None)
            users = _users()
            users[name]["last_login"] = _now()
            _save_users(users)
        return name
    _fail(keys)
    return None


# --- known browsers -------------------------------------------------------------
def _device_key() -> bytes:
    p = config_dir() / "device.key"
    with _lock:
        try:
            k = bytes.fromhex(p.read_text(encoding="ascii").strip())
            if len(k) == 32:
                return k
        except (OSError, ValueError):
            pass
        k = secrets.token_bytes(32)
        _write_text(p, k.hex())
        return k


def _device_mac(name: str, nonce: str, until: str) -> str:
    # tied to the password: changing it forgets the user's known browsers
    h = next((u.get("hash", "") for n, u in _users().items() if n.lower() == name.lower()), "")
    return hmac.new(_device_key(), f"{name.lower()}|{nonce}|{until}|{h}".encode(), hashlib.sha256).hexdigest()


def device_cookie(name: str) -> str:
    """Set on a browser that signed in: it only separates its failures from everybody else's."""
    nonce, until = secrets.token_hex(8), str(int(time.time()) + DEVICE_DAYS * 86400)
    return f"{nonce}.{until}.{_device_mac(name, nonce, until)}"


def device_of(cookie: str | None, name: str) -> str:
    """The id of the known browser, or "" (none, another user's, expired, altered)."""
    parts = str(cookie or "")[:200].split(".")
    if len(parts) != 3 or not parts[1].isdigit() or int(parts[1]) < time.time():
        return ""
    return parts[0] if hmac.compare_digest(parts[2], _device_mac(name, parts[0], parts[1])) else ""


# --- sessions -----------------------------------------------------------------
def create_session(name: str) -> str:
    token = secrets.token_urlsafe(32)
    with _lock:
        s = _read(_sessions_path())
        _expire(s)
        s[_key(token)] = {"user": name, "created": time.time(), "last": time.time()}
        _write(_sessions_path(), s)
    return token


def session_user(token: str | None) -> str | None:
    """The signed-in user of a session cookie, or None (unknown, expired, disabled)."""
    if not token:
        return None
    with _lock:
        s = _read(_sessions_path())
        rec = s.get(_key(token))
        if not rec:
            return None
        now = time.time()
        if _over(rec, now):
            s.pop(_key(token), None)
            _write(_sessions_path(), s)
            return None
        u = _users().get(rec.get("user", ""))
        if not u or not u.get("active", True):
            return None
        if now - rec.get("last", 0) > _touch_every:
            rec["last"] = now
            _write(_sessions_path(), s)
        return rec["user"]


def drop_session(token: str | None) -> None:
    if not token:
        return
    with _lock:
        s = _read(_sessions_path())
        if s.pop(_key(token), None) is not None:
            _write(_sessions_path(), s)


def drop_user_sessions(name: str) -> None:
    with _lock:
        s = _read(_sessions_path())
        kept = {k: v for k, v in s.items() if v.get("user") != name}
        if len(kept) != len(s):
            _write(_sessions_path(), kept)


def drop_all_sessions() -> int:
    """Everybody signs in again (the admin's button). How many there were."""
    with _lock:
        n = len(_read(_sessions_path()))
        _write(_sessions_path(), {})
        return n


def _over(rec: dict, now: float) -> bool:
    return (now - rec.get("last", 0) > SESSION_IDLE_HOURS * 3600
            or now - rec.get("created", 0) > SESSION_MAX_DAYS * 86400)


def _expire(s: dict) -> None:
    now = time.time()
    for k in [k for k, v in s.items() if _over(v, now)]:
        s.pop(k, None)


def _key(token: str) -> str:
    """Sessions are stored by the hash of their token: the file alone signs nobody in."""
    return hashlib.sha256(token.encode()).hexdigest()


# --- second factor --------------------------------------------------------------
def totp_on(name: str) -> bool:
    return bool((_users().get(name) or {}).get("totp"))


def totp_start(name: str, password: str) -> str:
    """A new secret, pending until :func:`totp_confirm` sees a code made with it."""
    with _lock:
        users = _users()
        u = users.get(name)
        if not u or not check_password(password or "", u.get("hash", "")):
            raise AuthError("The current password is not right.")
        if u.get("totp"):
            raise AuthError("Two-step sign-in is already on.")
        secret = totp.new_secret()
        u["totp_pending"] = secretstore.protect(secret)
        _save_users(users)
        return secret


def totp_confirm(name: str, code: str) -> list[str]:
    """Turn it on; the recovery codes, shown this once (only their hashes are kept)."""
    with _lock:
        users = _users()
        u = users.get(name) or {}
        secret = secretstore.reveal(u.get("totp_pending") or "")
        step = totp.match(secret, code) if secret else 0
        if not step:
            raise AuthError("That code is not right: check the clock of the phone and try the next one.")
        codes = ["-".join("".join(secrets.choice(_CODE_CHARS) for _ in range(5)) for _ in range(2)) for _ in range(RECOVERY_CODES)]
        u["totp"] = {"secret": u.pop("totp_pending"), "last": step, "recovery": [_code_hash(c) for c in codes]}
        _save_users(users)
        return codes


def totp_check(name: str, code: str) -> bool:
    """A code of the app, or a recovery code; each works once."""
    with _lock:
        users = _users()
        t = (users.get(name) or {}).get("totp")
        if not t:
            return True
        secret = secretstore.reveal(t.get("secret") or "")
        step = totp.match(secret, code, after=int(t.get("last") or 0)) if secret else 0
        if step:
            t["last"] = step
        else:
            h = _code_hash(code)
            if h not in t.get("recovery", []):
                return False
            t["recovery"].remove(h)
        _save_users(users)
        return True


def totp_off(name: str) -> None:
    """Turn it off (the user with their password and a code; the admin or the console for who lost both)."""
    with _lock:
        users = _users()
        if name not in users:
            raise AuthError(f"Unknown user {name}.")
        users[name].pop("totp", None)
        users[name].pop("totp_pending", None)
        _save_users(users)


def _code_hash(code: str) -> str:
    return hashlib.sha256(re.sub(r"[^A-Z0-9]", "", str(code)[:40].upper()).encode()).hexdigest()


# --- MCP tokens (one per user) --------------------------------------------------
def _tokens() -> dict[str, dict]:
    return _read(config_dir() / "mcp_tokens.json").get("tokens") or {}


def _save_tokens(t: dict[str, dict]) -> None:
    _write(config_dir() / "mcp_tokens.json", {"tokens": t})
    try:
        (config_dir() / "mcp_token.txt").unlink()       # the shared one of earlier versions: no longer valid
    except OSError:
        pass


def mcp_token_new(name: str) -> str:
    """A new MCP-over-HTTP token of this user (the one they had stops). Only its hash is kept."""
    with _lock:
        if name not in _users():
            raise AuthError(f"Unknown user {name}.")
        t = "dtx_" + secrets.token_urlsafe(32)
        kept = {h: r for h, r in _tokens().items() if r.get("user") != name}
        kept[_key(t)] = {"user": name, "created": _now()}
        _save_tokens(kept)
        return t


def mcp_token_drop(name: str) -> bool:
    with _lock:
        t = _tokens()
        kept = {h: r for h, r in t.items() if r.get("user") != name}
        if len(kept) != len(t):
            _save_tokens(kept)
        return len(kept) != len(t)


def mcp_token_info(name: str) -> dict:
    r = next((r for r in _tokens().values() if r.get("user") == name), None)
    return {"has_token": r is not None, "created": (r or {}).get("created", "")}


def mcp_token_user(presented: str | None) -> str | None:
    """Whose token this is, while that user exists and is active. Read on every request."""
    r = _tokens().get(_key(presented)) if presented else None
    u = _users().get(r.get("user", "")) if r else None
    return r["user"] if r and u and u.get("active", True) else None


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


# --- console ------------------------------------------------------------------
def main(argv: list[str] | None = None) -> int:
    import argparse
    import getpass
    ap = argparse.ArgumentParser(prog="python -m docutracex.users",
                                 description="DocuTraceX users from the console of this machine.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("reset-admin", help="set a new admin password (also creates the admin if missing)")
    r.add_argument("--password", help="the new password (asked for when omitted)")
    sub.add_parser("list", help="list the users")
    t = sub.add_parser("mcp-token", help="make a new MCP-over-HTTP token of a user (the one they had stops working)")
    t.add_argument("name")
    f = sub.add_parser("reset-2fa", help="turn two-step sign-in off for a user who lost the phone and the recovery codes")
    f.add_argument("name")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        for u in list_users():
            print(f"{u['username']:<24} {u['role']:<6} {'active' if u['active'] else 'disabled'}")
        return 0
    if a.cmd == "mcp-token":
        try:
            print(mcp_token_new(a.name))
        except AuthError as exc:
            print(exc)
            return 1
        return 0
    if a.cmd == "reset-2fa":
        try:
            totp_off(a.name)
        except AuthError as exc:
            print(exc)
            return 1
        print(f"Two-step sign-in is off for {a.name}.")
        return 0
    pw = a.password
    if pw is None:
        pw = getpass.getpass("New admin password: ")
        if pw != getpass.getpass("Repeat it: "):
            print("The two passwords differ.")
            return 1
    try:
        if needs_setup():
            setup_admin(pw)
        else:
            update_user(ADMIN, password=pw, active=True)
    except AuthError as exc:
        print(exc)
        return 1
    print("Admin password set; its sessions were closed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
