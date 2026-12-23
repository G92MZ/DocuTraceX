"""AI tab API: chat with an OpenAI-compatible endpoint, and MCP connection info."""

from __future__ import annotations

import asyncio
import json
import sys

from fastapi import APIRouter, Body, HTTPException, Request

from ..config import APP_ROOT, settings

router = APIRouter(prefix="/api", tags=["ai"])


@router.post("/ai/chat")
async def ai_chat(payload: dict = Body(...)) -> dict:
    """Ask a question; the model uses DocuTraceX's read-only tools to answer.
    The endpoint config comes from the browser (keys are not stored server-side)."""
    from .. import ai

    cfg = {k: payload.get(k) for k in ("base_url", "model", "api_key", "user", "extra_headers")}
    try:
        return await asyncio.to_thread(ai.chat, str(payload.get("message") or ""), cfg,
                                       payload.get("history") or [], payload.get("case_id") or None)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001
        # rev: gmzpt
        raise HTTPException(status_code=502, detail=f"AI endpoint error: {exc}") from exc


def _mcp_version(python: str) -> str | None:
    """The ``mcp`` version in the interpreter the MCP client will launch (the
    portable Python), probed in that interpreter as Diagnostics does — not in the
    web server's own process, which may run on another Python."""
    from ..deps import Dependency, check_in_interpreter
    got = check_in_interpreter(python, [Dependency("mcp", "mcp", "MCP server", False)])
    if got is not None:
        st = next((d for d in got[1] if d.import_name == "mcp"), None)
        return (st.version or "installed") if st and st.installed else None
    try:                                              # the probe could not run: this process
        import importlib.metadata as md
        return md.version("mcp")
    except Exception:  # noqa: BLE001
        return None


@router.get("/mcp/info")
async def mcp_info(request: Request) -> dict:
    """Everything needed to connect an MCP client to this installation."""
    from .. import ai_tools

    python = settings.portable_python() or sys.executable
    mcp_version = _mcp_version(python)
    env = {"PYTHONPATH": str(APP_ROOT), "DOCUTRACEX_CASES_DIR": str(settings.cases_dir)}
    desktop = {"mcpServers": {"docutracex": {"command": str(python), "args": ["-m", "docutracex.mcp_server"],
                                              "env": env}}}
    q = (lambda s: f'"{s}"') if sys.platform.startswith("win") else (lambda s: f"'{s}'")
    code = (f"claude mcp add docutracex -e PYTHONPATH={q(APP_ROOT)} -e DOCUTRACEX_CASES_DIR={q(settings.cases_dir)} "
            f"-- {q(python)} -m docutracex.mcp_server")
    # over HTTP, for clients on other machines (or apps that only speak HTTP)
    port = 8001
    if sys.platform.startswith("win"):
        http_run = (f'$env:PYTHONPATH="{APP_ROOT}"; $env:DOCUTRACEX_CASES_DIR="{settings.cases_dir}"; '
                    f'& "{python}" -m docutracex.mcp_server --http --host 0.0.0.0 --port {port}')
    else:
        http_run = (f"PYTHONPATH={q(APP_ROOT)} DOCUTRACEX_CASES_DIR={q(settings.cases_dir)} "
                    f"{q(python)} -m docutracex.mcp_server --http --host 0.0.0.0 --port {port}")
    host = request.url.hostname or "127.0.0.1"
    if host in ("0.0.0.0", "::"):
        host = "127.0.0.1"
    from .. import certs
    plain_run = ('$env:DOCUTRACEX_TLS="off"; ' if sys.platform.startswith("win") else "DOCUTRACEX_TLS=off ") + http_run
    plain_url = f"http://{host}:{port}/mcp"
    off = certs.mode() == "off"                       # this page is served unencrypted on purpose: so is the MCP
    http_run, http_url = (plain_run, plain_url) if off else (http_run, f"https://{host}:{port}/mcp")
    return {"python": str(python), "app_root": str(APP_ROOT), "cases_dir": str(settings.cases_dir),
            "http_run": http_run, "http_url": http_url,
            "plain_run": "" if off else plain_run, "plain_url": "" if off else plain_url,
            "local_ca": bool(certs.info()["local_ca"]),
            "claude_code_http": f"claude mcp add --transport http docutracex {http_url}",
            "mcp_installed": mcp_version is not None, "mcp_version": mcp_version,
            "run": f"{q(python)} -m docutracex.mcp_server", "env": env,
            "claude_desktop": json.dumps(desktop, indent=2), "claude_code": code,
            "tools": [{"signature": s, "description": d} for s, d in ai_tools.TOOLS_DOC]}
