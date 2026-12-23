"""Entry point: ``python -m docutracex`` (or the ``docutracex`` script).

The web app runs on the interpreter that launches it (your Python). The bundled
analysis tools run on the portable Python under ``tools/`` — see run.py, which
ensures the portable exists before starting the app.
"""

from __future__ import annotations

import sys
from pathlib import Path

import uvicorn

from .config import settings
from .logging_config import configure_logging, get_logger

log = get_logger(__name__)


def _ensure_portable() -> None:
    """Ensure the portable Python + tools exist (provision on first run).

    Best-effort: never blocks app startup. Skip with DOCUTRACEX_SKIP_SETUP=1.
    """
    import os

    if os.environ.get("DOCUTRACEX_SKIP_SETUP") == "1":
        return
    scripts_dir = Path(__file__).resolve().parent.parent / "scripts"
    try:
        sys.path.insert(0, str(scripts_dir))
        from setup_portable_python import ensure  # type: ignore
        ensure()
    except Exception as exc:  # noqa: BLE001
        log.warning("Portable setup check failed: %s", exc)


def _prefetch_free_proxies() -> None:
    """Refresh the free proxy lists (ProxyScrape) in the background, so
    "Connect to free proxy" in Settings is instant. Never blocks startup."""
    import os

    if os.environ.get("DOCUTRACEX_SKIP_SETUP") == "1":
        return
    try:
        from .netcheck import freeproxy
        # gmzpt
        freeproxy.refresh_all_async()
    except Exception as exc:  # noqa: BLE001
        log.warning("Free proxy list prefetch failed: %s", exc)


def access_urls(host: str, port: int, scheme: str = "http") -> list[str]:
    """The addresses to open: this machine, plus its LAN IPs when listening on all interfaces."""
    if host not in ("0.0.0.0", "::", ""):
        return [f"{scheme}://{host}:{port}"]
    from .certs import lan_ips
    return [f"{scheme}://127.0.0.1:{port}  (this computer)"] \
        + [f"{scheme}://{ip}:{port}  (other computers)" for ip in lan_ips()]


def main() -> None:
    configure_logging(settings.log_level)
    _ensure_portable()
    _prefetch_free_proxies()
    from . import certs
    try:
        plan = certs.plan(settings.host)
    except certs.TLSError as exc:
        raise SystemExit(f"HTTPS: {exc}") from exc
    if plan.note:
        log.error("HTTPS: %s", plan.note)
    if plan.scheme == "http" and plan.host not in certs.LOOPBACK:
        log.warning("Plain HTTP on the network: passwords and cases travel unencrypted")
    for url in access_urls(plan.host, settings.port, plan.scheme):
        log.info("DocuTraceX: %s", url)
    if plan.own:
        log.info("HTTPS: browsers warn until they trust %s", certs.folder() / "ca.crt")
        log.info("HTTPS: its SHA-256 fingerprint: %s", certs.fingerprint(certs.folder() / "ca.crt"))
    from .winloop import uvicorn_loop
    uvicorn.run(
        "docutracex.app:app",
        port=settings.port,
        log_level=settings.log_level.lower(),
        loop=uvicorn_loop(),          # Windows: Selector (Proactor stops accepting on WinError 64)
        **plan.uvicorn(),             # address, certificate, trusted proxy
    )


if __name__ == "__main__":
    main()
