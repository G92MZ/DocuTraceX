"""FastAPI application factory.

Serves the local web UI and a health endpoint. Analysis modules and the case
lifecycle are wired in later phases.
"""

from __future__ import annotations

import os
import sys
import threading
from pathlib import Path

from fastapi import Body, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from . import __version__
from .api.ai_api import router as ai_router
from .api.auth_api import router as auth_router
from .api.cases import router as cases_router
from .api.dynamic_api import router as dynamic_router
from .api.registry_api import router as registry_router
from .api.reputation_api import router as reputation_router
from .api.settings_api import router as settings_router
from .api.version_api import router as version_router
from .api.yara import router as yara_router
from .config import settings
from .deps import log_startup_report, run_checks
from .errors import DocuTraceXError
from .logging_config import configure_logging, get_logger

log = get_logger(__name__)

_WEB_DIR = Path(__file__).resolve().parent / "web"
_TEMPLATES = Jinja2Templates(directory=str(_WEB_DIR / "templates"))


def _asset_version(static_dir: Path) -> str:
    """Cache-busting token for /static assets: changes whenever a file changes,
    so browsers never keep running a stale app.js/app.css after an update."""
    try:
        return str(max(int(f.stat().st_mtime) for f in static_dir.iterdir() if f.is_file()))
    except (OSError, ValueError):
        return __version__


def create_app() -> FastAPI:
    configure_logging(settings.log_level)
    settings.ensure_dirs()

    # Check dependencies at startup and log a concise report.
    log_startup_report()
    # Dynamic analysis: remove any disposable dtx-run-* distro a crash or a closed app left behind.
    if "pytest" not in sys.modules:
        from .dynamic import runs as _dyn_runs
        from .dynamic import wsl as _dyn_wsl
        if _dyn_wsl.executable():
            def _orphans() -> None:
                try:
                    gone = _dyn_runs.cleanup_orphans()
                    if gone:
                        log.warning("Dynamic analysis: removed leftover sandbox copies %s", ", ".join(gone))
                except Exception:
                    log.exception("Dynamic analysis: could not clean leftover sandbox copies")
            threading.Thread(target=_orphans, name="dtx-orphans", daemon=True).start()
    # Can the analyses be isolated here? Checked by starting a container, in the background.
    if "pytest" not in sys.modules:
        from . import isolation
        threading.Thread(target=isolation.on_start, name="dtx-isolation", daemon=True).start()
    # YARA rules: recompiled from the configured paths on every start, in the background.
    if "pytest" not in sys.modules and not os.environ.get("PYTEST_CURRENT_TEST") \
            and os.environ.get("DOCUTRACEX_YARA_RECOMPILE", "1") != "0":
        try:
            from . import yara_engine
            yara_engine.recompile_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("YARA rules not recompiled: %s", exc)
    # Email reputation lists: refreshed in the background when older than a day.
    if "pytest" not in sys.modules and not os.environ.get("PYTEST_CURRENT_TEST") and os.environ.get("DOCUTRACEX_MAILINTEL_REFRESH", "1") != "0":
        try:
            from . import mailintel
            mailintel.refresh_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("email reputation lists not refreshed: %s", exc)
        try:                                       # RMM catalogue: weekly, in the background
            from . import lolrmm
            lolrmm.refresh_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("LOLRMM catalogue not refreshed: %s", exc)
        try:                                       # family YARA (CAPE / ditekSHen) for the C2 view: weekly
            from .c2 import familyrules
            familyrules.refresh_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("family YARA rules not refreshed: %s", exc)
        try:                                       # HijackLibs (DLL side-loading catalogue): weekly
            from . import hijacklibs
            hijacklibs.refresh_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("HijackLibs catalogue not refreshed: %s", exc)
        try:                                       # what each Windows API is used for (capa's rules): weekly
            from . import capaapis
            capaapis.refresh_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("API catalogue not refreshed: %s", exc)
        try:                                       # RECmd batch files (registry catalogue): weekly
            from .registry import catalog as reg_catalog
            reg_catalog.refresh_in_background()
        except Exception as exc:  # noqa: BLE001
            log.warning("RECmd batch files not refreshed: %s", exc)

    try:                                           # background jobs a restart ended: interrupted
        from . import flossbg
        if (n := flossbg.recover_interrupted(settings.cases_dir)):
            log.info("%d background job(s) ended by a restart marked as interrupted", n)
    except Exception as exc:  # noqa: BLE001
        log.warning("interrupted background jobs not checked: %s", exc)

    # no /docs, /redoc: they load scripts from other sites
    from . import appsettings as _settings
    _settings.encrypt_stored()
    if "pytest" not in sys.modules:
        from . import retention
        retention.start()

    app = FastAPI(title="DocuTraceX", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)

    static_dir = _WEB_DIR / "static"
    if static_dir.is_dir():
        # gmzpt
        app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")

    @app.exception_handler(DocuTraceXError)
    async def _app_error_handler(_request: Request, exc: DocuTraceXError) -> JSONResponse:
        log.warning("Application error: %s", exc)
        return JSONResponse(status_code=400, content={"error": str(exc)})

    app.include_router(auth_router)
    app.include_router(cases_router)
    app.include_router(registry_router)
    app.include_router(reputation_router)
    app.include_router(yara_router)
    app.include_router(settings_router)
    app.include_router(ai_router)
    app.include_router(version_router)
    app.include_router(dynamic_router)

    @app.get("/health", response_class=JSONResponse)
    async def health() -> dict:
        return {"status": "ok", "version": __version__}

    @app.get("/api/diagnostics", response_class=JSONResponse)
    async def diagnostics() -> dict:
        return {"version": __version__, **run_checks()}

    @app.get("/api/diagnostics/retry", response_class=JSONResponse)
    async def diagnostics_retry_status() -> dict:
        from . import diag_retry
        return diag_retry.status()

    @app.post("/api/diagnostics/retry", response_class=JSONResponse)
    async def diagnostics_retry(payload: dict = Body(...)):
        from . import diag_retry
        try:
            return diag_retry.start(str(payload.get("component") or ""))
        except ValueError as exc:
            return JSONResponse(status_code=400, content={"error": str(exc)})
        except RuntimeError as exc:
            return JSONResponse(status_code=409, content={"error": str(exc)})

    @app.get("/api/tasks", response_class=JSONResponse)
    async def tasks() -> dict:
        from .tasks import manager
        items = manager.list()
        return {"tasks": items, "active": sum(1 for t in items if t["state"] in
                                              ("queued", "running", "cancelling"))}

    @app.post("/api/tasks/{task_id}/cancel", response_class=JSONResponse)
    async def cancel_task(task_id: str) -> JSONResponse:
        from .tasks import manager
        ok = manager.cancel(task_id)
        if not ok:
            return JSONResponse(status_code=409,
                                content={"error": "Task cannot be cancelled (unknown or already finished)."})
        return JSONResponse(content={"cancelled": task_id, "task": manager.get(task_id)})

    @app.get("/login", response_class=HTMLResponse)
    async def login_page(request: Request) -> HTMLResponse:
        from . import users
        return _TEMPLATES.TemplateResponse(
            request, "login.html",
            {"version": __version__, "asset_version": _asset_version(static_dir),
             "setup": users.needs_setup(), "min_password": users.MIN_PASSWORD},
        )

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        return _TEMPLATES.TemplateResponse(
            request, "index.html",
            {"version": __version__, "asset_version": _asset_version(static_dir)},
        )

    # every request: sign-in gate, CSRF header for changes, audit trail (authmw.py)
    from .authmw import AuthAudit
    from .bodylimit import BodyLimit
    app.add_middleware(AuthAudit)
    app.add_middleware(BodyLimit)                     # a request too large is never read whole
    from .headers import SecurityHeaders
    app.add_middleware(SecurityHeaders)               # outermost: refusals carry them too

    from . import users as _users
    if "pytest" not in sys.modules and _users.needs_setup():
        log.warning("First start: set the admin password in the browser. SETUP CODE: %s", _users.setup_code())
    log.info("DocuTraceX %s ready", __version__)
    return app


app = create_app()
