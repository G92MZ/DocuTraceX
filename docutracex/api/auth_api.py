"""Sign-in, first start, the user list, the audit trail and the MCP token.

Everyone signed in analyses, marks and reports; only the admin role changes the settings
(authmw.py), manages users and reads the audit trail. Each user has their own MCP token.
"""

from __future__ import annotations

import csv
import io

from fastapi import APIRouter, Body, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response

from .. import audit, csvsafe, totp, users

router = APIRouter(prefix="/api", tags=["auth"])


def _addr(request: Request) -> str:
    return request.client.host if request.client else ""


def _me(request: Request) -> str:
    return getattr(request.state, "user", "") or ""


def _admin(request: Request) -> str:
    me = _me(request)
    if not me or users.role(me) != "admin":
        raise HTTPException(status_code=403, detail="Only the admin can do this.")
    return me


def _cookie(request: Request, resp: Response, token: str, device: str = "") -> None:
    secure = request.url.scheme == "https"                # behind a trusted proxy, the one it says
    resp.set_cookie(users.COOKIE, token, httponly=True, samesite="strict", path="/", secure=secure,
                    max_age=users.SESSION_MAX_DAYS * 86400)
    if device:                                         # this browser signed in as this user
        resp.set_cookie(users.DEVICE_COOKIE, users.device_cookie(device), httponly=True, samesite="strict", secure=secure,
                        path="/api/auth", max_age=users.DEVICE_DAYS * 86400)


# --- sign-in --------------------------------------------------------------------
@router.get("/auth/status")
async def status(request: Request) -> dict:
    me = users.session_user(request.cookies.get(users.COOKIE))
    return {"setup_required": users.needs_setup(), "user": me or "",
            "role": users.role(me) if me else "", "two_factor": users.totp_on(me) if me else False, "min_password": users.MIN_PASSWORD}


@router.post("/auth/setup")
async def setup(request: Request, payload: dict = Body(...)) -> JSONResponse:
    """First start: set the admin password (only while none is set)."""
    if not users.needs_setup():
        raise HTTPException(status_code=409, detail="The admin password is already set.")
    addr = _addr(request)
    if users.locked_out(addr):
        raise HTTPException(status_code=429, detail="Too many failed attempts: try again in a few minutes.")
    if not users.setup_code_ok(str(payload.get("code") or ""), addr):
        audit.record("", "wrong setup code (first start)", addr=addr, request="POST /api/auth/setup", status=403,
                     anonymous=True)
        raise HTTPException(status_code=403, detail="The setup code is not right: it is printed on the console "
                                                    "where DocuTraceX was started.")
    try:
        users.setup_admin(str(payload.get("password") or ""))
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit.record(users.ADMIN, "set the admin password (first start)", addr=_addr(request),
                 request="POST /api/auth/setup", status=200)
    resp = JSONResponse({"user": users.ADMIN, "role": "admin"})
    _cookie(request, resp, users.create_session(users.ADMIN), device=users.ADMIN)
    return resp


@router.post("/auth/login")
async def login(request: Request, payload: dict = Body(...)) -> JSONResponse:
    name = str(payload.get("username") or "").strip()
    addr = _addr(request)
    device = request.cookies.get(users.DEVICE_COOKIE)
    wait = users.locked_out(addr, name or "-", device)
    if wait:
        audit.record(name, "sign-in refused (too many failures)", addr=addr, request="POST /api/auth/login",
                     status=429, anonymous=True)
        raise HTTPException(status_code=429,
                            detail=f"Too many failed attempts: try again in {max(1, wait // 60)} minute(s).")
    try:
        right = users.authenticate(name, str(payload.get("password") or ""), addr, device, str(payload.get("code") or ""))
    except users.CodeNeeded:
        return JSONResponse(status_code=401, content={"need_code": True, "detail": "Enter the code of your authenticator app."})
    if not right:
        audit.record(name, "failed sign-in", addr=addr, request="POST /api/auth/login", status=401,
                     anonymous=True)
        raise HTTPException(status_code=401, detail="Wrong user name, password or code.")
    audit.record(name, "signed in", addr=addr, request="POST /api/auth/login", status=200)
    resp = JSONResponse({"user": name, "role": users.role(name)})
    _cookie(request, resp, users.create_session(name), device=name)
    return resp


@router.post("/auth/logout")
async def logout(request: Request) -> JSONResponse:
    users.drop_session(request.cookies.get(users.COOKIE))
    if _me(request):
        audit.record(_me(request), "signed out", addr=_addr(request), request="POST /api/auth/logout", status=200)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(users.COOKIE, path="/")
    return resp


@router.post("/auth/logout-all")
async def logout_all(request: Request, payload: dict = Body(default={})) -> JSONResponse:
    """Close every session of this user — or, the admin with ``{"everyone": true}``, everybody's."""
    me = _me(request)
    if not me:
        raise HTTPException(status_code=401, detail="Sign in first.")
    if payload.get("everyone"):
        _admin(request)
        users.drop_all_sessions()
        what = "closed everybody's sessions"
    else:
        users.drop_user_sessions(me)
        what = "closed all their sessions"
    audit.record(me, what, addr=_addr(request), request="POST /api/auth/logout-all", status=200)
    resp = JSONResponse({"ok": True})
    resp.delete_cookie(users.COOKIE, path="/")
    return resp


@router.post("/auth/password")
async def own_password(request: Request, payload: dict = Body(...)) -> JSONResponse:
    """Any user: change their own password (the current one is required)."""
    me = _me(request)
    try:
        users.change_own_password(me, str(payload.get("current") or ""), str(payload.get("new") or ""))
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    resp = JSONResponse({"ok": True})
    _cookie(request, resp, users.create_session(me), device=me)  # the other sessions were closed
    return resp


# --- users (admin) ----------------------------------------------------------------
@router.get("/users")
async def list_users(request: Request) -> dict:
    _admin(request)
    return {"users": users.list_users(), "me": _me(request)}


@router.post("/users")
async def create_user(request: Request, payload: dict = Body(...)) -> dict:
    _admin(request)
    try:
        return users.create_user(str(payload.get("username") or ""), str(payload.get("password") or ""),
                                 str(payload.get("role") or "user"))
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.put("/users/{name}")
async def update_user(name: str, request: Request, payload: dict = Body(...)) -> dict:
    me = _admin(request)
    try:
        if payload.get("reset_2fa"):
            users.totp_off(name)
            audit.record(me, f"turned two-step sign-in off for {name}", addr=_addr(request), request=f"PUT /api/users/{name}", status=200)
        return users.update_user(name, password=payload.get("password"),
                                 active=payload.get("active"), user_role=payload.get("role"))
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/users/{name}")
async def delete_user(name: str, request: Request) -> dict:
    _admin(request)
    try:
        users.delete_user(name)
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"deleted": name}


# --- audit (admin) ----------------------------------------------------------------
@router.get("/audit")
async def audit_log(request: Request, user: str = Query(""), action: str = Query(""), case: str = Query(""),
                    limit: int = Query(500, ge=1, le=20000)) -> dict:
    _admin(request)
    return {"entries": audit.read(user=user, action=action, case=case, limit=limit)}


@router.get("/audit.csv")
async def audit_csv(request: Request, user: str = Query(""), action: str = Query(""),
                    case: str = Query("")) -> Response:
    _admin(request)
    buf = io.StringIO()
    w = csv.writer(buf)
    cols = ["time", "user", "action", "case", "detail", "addr", "request", "status"]
    w.writerow(cols)
    for e in audit.read(user=user, action=action, case=case, limit=1_000_000):
        w.writerow(csvsafe.row(e.get(c, "") for c in cols))
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="docutracex_audit.csv"'})


# --- two-step sign-in ---------------------------------------------------------------
@router.post("/auth/2fa/start")
async def two_factor_start(request: Request, payload: dict = Body(...)) -> dict:
    """The secret and its QR; it is not on until a code confirms it."""
    import base64
    import socket
    me = _me(request)
    try:
        secret = users.totp_start(me, str(payload.get("password") or ""))
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    svg = totp.qr_svg(totp.uri(secret, me, socket.gethostname()))
    return {"secret": secret, "qr": "data:image/svg+xml;base64," + base64.b64encode(svg.encode()).decode()}


@router.post("/auth/2fa/confirm")
async def two_factor_confirm(request: Request, payload: dict = Body(...)) -> dict:
    me = _me(request)
    try:
        codes = users.totp_confirm(me, str(payload.get("code") or ""))
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit.record(me, "turned two-step sign-in on", addr=_addr(request), request="POST /api/auth/2fa/confirm", status=200)
    return {"recovery_codes": codes}


@router.post("/auth/2fa/off")
async def two_factor_off(request: Request, payload: dict = Body(...)) -> dict:
    me, addr = _me(request), _addr(request)
    try:
        right = users.authenticate(me, str(payload.get("password") or ""), addr, request.cookies.get(users.DEVICE_COOKIE),
                                   str(payload.get("code") or ""))
    except users.CodeNeeded:
        right = None
    if not right:
        raise HTTPException(status_code=400, detail="The password or the code is not right.")
    users.totp_off(me)
    audit.record(me, "turned two-step sign-in off", addr=addr, request="POST /api/auth/2fa/off", status=200)
    return {"ok": True}


# --- MCP token ---------------------------------------------------------------------
@router.get("/mcp/token")
async def mcp_token(request: Request) -> dict:
    """Whether this user has one (it is shown only when it is made)."""
    return users.mcp_token_info(_me(request))


@router.post("/mcp/token")
async def new_mcp_token(request: Request) -> dict:
    try:
        return {"token": users.mcp_token_new(_me(request))}
    except users.AuthError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.delete("/mcp/token")
async def drop_mcp_token(request: Request) -> dict:
    return {"dropped": users.mcp_token_drop(_me(request))}
