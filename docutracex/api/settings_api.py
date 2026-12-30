"""Settings API: network (proxy, risk acknowledgement) and its test."""

from __future__ import annotations

import asyncio

from fastapi import APIRouter, Body, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response

from .. import appsettings

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("/tls")
async def tls_info() -> dict:
    """The HTTPS certificate served and the fingerprint of the local CA (certs.py)."""
    from .. import certs
    return certs.info()


@router.get("/tls/ca.crt")
async def tls_ca() -> Response:
    """The local CA's certificate (public), to trust it on the other computers."""
    from .. import certs
    p = certs.folder() / "ca.crt"
    if not p.is_file():
        raise HTTPException(status_code=404, detail="There is no local CA: DocuTraceX is not serving a certificate of its own.")
    return Response(p.read_bytes(), media_type="application/x-x509-ca-cert",
                    headers={"Content-Disposition": 'attachment; filename="docutracex-ca.crt"'})


@router.get("/tls/bundle.pem")
def tls_bundle() -> Response:
    """The public CAs plus the local one, for clients that ignore the system's list (SSL_CERT_FILE)."""
    from .. import certs
    try:
        data = certs.bundle()
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="There is no local CA: DocuTraceX is not serving a certificate of its own.") from None
    except certs.TLSError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    return Response(data, media_type="application/x-pem-file",
                    headers={"Content-Disposition": 'attachment; filename="docutracex-bundle.pem"'})


@router.get("/rules")
async def get_rule_settings() -> dict:
    from ..ruledraft import LEVELS
    return {**appsettings.rule_settings(), "levels": list(LEVELS)}


@router.put("/rules")
async def put_rule_settings(payload: dict = Body(...)) -> dict:
    try:
        appsettings.set_rule_settings(payload.get("prefix"), payload.get("level"))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return await get_rule_settings()


@router.get("/analysis")
async def get_analysis() -> dict:
    from .. import isolation
    from ..emulation import decrypt
    return {"concurrency": appsettings.analysis_concurrency(),
            "min": appsettings.MIN_CONCURRENCY, "max": appsettings.MAX_CONCURRENCY,
            "sandbox": appsettings.sandbox_mode(), "sandbox_modes": list(appsettings.SANDBOX_MODES),
            "emulate_decryption": appsettings.emulate_decryption(), "emulator_installed": decrypt.available(), **isolation.public()}


@router.put("/analysis")
async def put_analysis(payload: dict = Body(...)) -> dict:
    if "isolation" in payload:
        import asyncio

        from .. import isolation
        try:
            m = isolation.set_mode(payload["isolation"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if m != "off":
            await asyncio.to_thread(isolation.check)
        if not {"sandbox", "concurrency", "emulate_decryption"} & set(payload):
            return await get_analysis()
    if "emulate_decryption" in payload:
        try:
            appsettings.set_emulate_decryption(payload["emulate_decryption"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not {"sandbox", "concurrency"} & set(payload):
            return await get_analysis()
    if "sandbox" in payload:
        try:
            appsettings.set_sandbox_mode(payload["sandbox"])
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if "concurrency" not in payload:
            return await get_analysis()
    if "concurrency" not in payload:
        raise HTTPException(status_code=400, detail="concurrency is required")
    try:
        n = int(payload["concurrency"])
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="concurrency must be a number") from exc
    n = appsettings.set_concurrency(n)
    from ..tasks import manager
    manager.reconcile()
    return await get_analysis()


@router.get("/network")
async def get_network() -> dict:
    from ..netcheck import freeproxy, ipinfo, shot

    from .. import tlds

    return {**appsettings.public_network(), "ipdb": ipinfo.db_status(), "tlds": tlds.status(),
            "chromium": shot.browsers_path().is_dir(), "free_lists": freeproxy.status()}


@router.put("/network")
async def put_network(payload: dict = Body(...)) -> dict:
    data = appsettings.load()
    net = data["network"]
    if "proxy" in payload:
        incoming = dict(payload["proxy"] or {})
        if incoming.get("password") is None:  # not sent: keep the stored one
            incoming["password"] = net["proxy"].get("password", "")
        try:
            net["proxy"] = appsettings.validate_proxy(incoming)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    if "risk_accepted" in payload:
        net["risk_accepted"] = bool(payload["risk_accepted"])
    appsettings.save(data)
    return appsettings.public_network()


@router.post("/network/test")
async def test_network(payload: dict = Body(default={})) -> dict:
    """Public IP seen through the proxy (the one in the form, or the saved one)."""
    from ..netcheck import http

    proxy = appsettings.proxy_url()
    if payload.get("proxy"):
        p = dict(payload["proxy"])
        if p.get("password") is None:
            p["password"] = appsettings.load()["network"]["proxy"].get("password", "")
        try:
            p = appsettings.validate_proxy({**p, "enabled": True})
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        proxy = appsettings.proxy_url({"proxy": p})
    res = await asyncio.to_thread(http.egress_ip, proxy)
    res["via"] = "proxy" if proxy else "direct"
    return res


@router.post("/network/free-proxy")
async def free_proxy(payload: dict = Body(default={})) -> dict:
    """Pick a working proxy from the ProxyScrape free list and make it the app's
    proxy (``rotate``: skip the current one). Tests candidates in parallel."""
    from ..netcheck import freeproxy

    # tag: gmzpt
    protocol = str(payload.get("protocol") or "http").lower()
    country = str(payload.get("country") or "").strip()[:2]
    try:
        found = await asyncio.to_thread(freeproxy.connect, protocol, country, bool(payload.get("rotate")))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except Exception as exc:  # noqa: BLE001  (list download failed, offline…)
        raise HTTPException(status_code=502, detail=f"free proxy list unavailable: {exc}") from exc
    return {"found": found, **appsettings.public_network()}


@router.post("/tlds/refresh")
async def refresh_tlds() -> dict:
    """Download the IANA TLD list again (never through the proxy of Settings)."""
    from .. import tlds

    try:
        return await asyncio.to_thread(tlds.download)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Could not download the IANA list: {exc}") from exc


@router.get("/mailintel")
async def mailintel_status() -> dict:
    """Email reputation lists (free webmail, disposable, phishing, URLhaus): state."""
    from .. import mailintel
    return mailintel.status()


@router.post("/mailintel/refresh")
async def mailintel_refresh() -> dict:
    """Download the email reputation lists again (never through the proxy of Settings)."""
    from .. import mailintel
    return await asyncio.to_thread(mailintel.refresh)


@router.get("/abusech")
async def abusech_get() -> dict:
    """Whether an abuse.ch Auth-Key is set (never returned in full)."""
    return appsettings.public_abusech()


@router.put("/abusech")
async def abusech_put(body: dict = Body(...)) -> dict:
    """Store the free abuse.ch Auth-Key used to download the URLhaus export ("" removes it)."""
    try:
        return appsettings.set_abusech_key(str(body.get("auth_key") or ""))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/reputation")
async def reputation_get() -> dict:
    """VirusTotal / AbuseIPDB keys (never returned in full), the abuse.ch one MalwareBazaar shares, options."""
    from .. import reputation
    return reputation.public_settings()


@router.put("/reputation")
async def reputation_put(body: dict = Body(...)) -> dict:
    """Store ``vt_key`` / ``abuseipdb_key`` ("" removes one), ``vt_premium`` and ``auto``."""
    from .. import reputation
    try:
        return reputation.save_settings(body)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/tenant-lookup")
async def tenant_lookup_get() -> dict:
    """Whether X-MS-Exchange-CrossTenant-Id is resolved with AZMap (on by default)."""
    return {"enabled": bool(appsettings.load().get("tenant_lookup", True))}


@router.put("/tenant-lookup")
async def tenant_lookup_put(body: dict = Body(...)) -> dict:
    data = appsettings.load()
    data["tenant_lookup"] = bool(body.get("enabled", True))
    appsettings.save(data)
    return {"enabled": data["tenant_lookup"]}


@router.get("/tenant-fyi-lookup")
async def tenant_fyi_lookup_get() -> dict:
    """Whether the tenant ID is also looked up in tenant.fyi (names, current and former domains; on by default)."""
    return {"enabled": bool(appsettings.load().get("tenant_fyi_lookup", True))}


@router.put("/tenant-fyi-lookup")
async def tenant_fyi_lookup_put(body: dict = Body(...)) -> dict:
    data = appsettings.load()
    data["tenant_fyi_lookup"] = bool(body.get("enabled", True))
    appsettings.save(data)
    return {"enabled": data["tenant_fyi_lookup"]}


@router.get("/c2-families")
async def c2_families() -> dict:
    """The families the C2 tab covers in depth, with what each one is and what is read from it."""
    from ..c2.families import FAMILIES
    return {"families": [{k: v for k, v in f.items() if k != "match"} for f in FAMILIES]}


@router.get("/lolrmm")
async def lolrmm_status() -> dict:
    """The LOLRMM catalogue the RMM extractor uses: source, size, date."""
    from .. import lolrmm
    return lolrmm.status()


@router.post("/lolrmm/refresh")
async def lolrmm_refresh() -> dict:
    """Download the LOLRMM catalogue again (never through the proxy of Settings)."""
    from .. import lolrmm
    from ..c2 import registry
    try:
        st = await asyncio.to_thread(lolrmm.download)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Could not download the LOLRMM catalogue: {exc}") from exc
    registry.dependency_status("rmm", refresh=True)
    return st


@router.get("/c2rules")
async def c2rules_status() -> dict:
    """The family YARA rule sets the C2 analysis uses (CAPE, ditekSHen): files, dates, errors."""
    from ..c2 import familyrules
    return familyrules.status()


@router.post("/c2rules/refresh")
async def c2rules_refresh() -> dict:
    """Download the family YARA rule sets again (never through the proxy of Settings)."""
    from ..c2 import familyrules
    try:
        return await asyncio.to_thread(familyrules.download)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Could not download the family YARA rules: {exc}") from exc


@router.get("/hijacklibs")
async def hijacklibs_status() -> dict:
    """The HijackLibs catalogue the DLL side-loading check uses: source, size, date."""
    from .. import hijacklibs
    return hijacklibs.status()


@router.post("/hijacklibs/refresh")
async def hijacklibs_refresh() -> dict:
    """Download the HijackLibs catalogue again (never through the proxy of Settings)."""
    from .. import hijacklibs
    try:
        return await asyncio.to_thread(hijacklibs.download)
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=502, detail=f"Could not download the HijackLibs catalogue: {exc}") from exc


@router.get("/c2-shared")
async def c2_shared_get() -> dict:
    """Cobalt Strike watermarks / public-key SHA-256 known to be shared (leaked, cracked):
    shown with their note, never used to link cases. One per line: ``value note``."""
    from ..c2.cobalt import KNOWN_WATERMARKS
    st = appsettings.load().get("c2_shared") or {}
    lines = [f"{k} {v}".strip() for k, v in (st.get("watermarks") or {}).items()]
    lines += [f"{k} {v}".strip() for k, v in (st.get("pubkeys") or {}).items()]
    return {"text": "\n".join(lines), "builtin": {str(k): v for k, v in KNOWN_WATERMARKS.items()}}


@router.put("/c2-shared")
async def c2_shared_put(body: dict = Body(...)) -> dict:
    import re as _re
    wms: dict[str, str] = {}
    keys: dict[str, str] = {}
    bad = []
    for ln in str(body.get("text") or "").splitlines()[:1000]:
        ln = ln.strip()
        if not ln or ln.startswith("#"):
            continue
        val, _, note = ln.partition(" ")
        note = note.strip()[:200]
        if val.isdigit() and len(val) <= 10:
            wms[val] = note
        elif _re.fullmatch(r"[0-9a-fA-F]{64}", val):
            keys[val.lower()] = note
        else:
            bad.append(val[:80])
    data = appsettings.load()
    data["c2_shared"] = {"watermarks": wms, "pubkeys": keys}
    appsettings.save(data)
    return {"watermarks": len(wms), "pubkeys": len(keys), "ignored": bad[:20]}


def _admin_again(request: Request, password: str) -> None:
    """The backup holds every key, and restoring one replaces the users: the password once more."""
    from .. import users
    me = getattr(request.state, "user", "") or ""
    addr = request.client.host if request.client else ""
    if users.locked_out(addr, me or "-"):
        raise HTTPException(status_code=429, detail="Too many failed attempts: try again in a few minutes.")
    if not users.password_ok(me, password):
        users.failed_password(addr, me)
        raise HTTPException(status_code=400, detail="Your current password is not right.")


@router.get("/retention")
async def retention_get(days: int | None = Query(None, ge=0, le=3650)) -> dict:
    """The days set (0 = cases are never deleted), and how many cases would go now with ``days``."""
    from .. import retention
    n = retention.days()
    return {"days": n, "old_now": len(await asyncio.to_thread(retention.old_cases, n if days is None else days))}


@router.put("/retention")
async def retention_put(body: dict = Body(...)) -> dict:
    from .. import retention
    try:
        return {"days": retention.set_days(body.get("days"))}
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post("/backup")
async def backup_create(request: Request, body: dict = Body(...)) -> Response:
    import time

    from .. import backup
    _admin_again(request, str(body.get("current") or ""))
    try:
        box = await asyncio.to_thread(backup.create, str(body.get("password") or ""))
    except backup.BackupError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return Response(box, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="docutracex-{time.strftime("%Y%m%d")}.dtxbackup"', "Cache-Control": "no-store"})


@router.post("/restore")
async def backup_restore(request: Request, file: UploadFile = File(...), password: str = Form(...),  # noqa: B008
                         current: str = Form(...)) -> dict:
    from .. import backup
    _admin_again(request, current)
    try:
        return await asyncio.to_thread(backup.restore, await file.read(), password)
    except backup.BackupError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/ai-endpoints")
async def ai_endpoints_get() -> dict:
    """Addresses on the internal network the AI tab may use (public ones need no listing)."""
    from .. import ai
    return {"endpoints": ai.endpoints()}


@router.put("/ai-endpoints")
async def ai_endpoints_put(body: dict = Body(...)) -> dict:
    from .. import ai
    raw = body.get("endpoints") or []
    lines = raw.splitlines() if isinstance(raw, str) else [str(x) for x in raw]
    try:
        got = list(dict.fromkeys(ai.origin(x) for x in lines if x.strip()))[:100]
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    data = appsettings.load()
    data.setdefault("ai", {})["endpoints"] = got
    appsettings.save(data)
    return {"endpoints": got}


@router.get("/allowed-countries")
async def allowed_countries_get() -> dict:
    """ISO country codes the organisation expects mail servers in (empty = no check)."""
    return {"countries": list(appsettings.load().get("allowed_countries") or [])}


@router.put("/allowed-countries")
async def allowed_countries_put(body: dict = Body(...)) -> dict:
    import re as _re
    raw = body.get("countries") or []
    if isinstance(raw, str):
        raw = _re.split(r"[\s,;]+", raw)
    codes = sorted({str(c).strip().upper() for c in raw if _re.fullmatch(r"[A-Za-z]{2}", str(c).strip())})
    data = appsettings.load()
    data["allowed_countries"] = codes[:250]
    appsettings.save(data)
    return {"countries": data["allowed_countries"]}


@router.get("/email")
async def email_settings_get() -> dict:
    return appsettings.email_settings()


@router.put("/email")
async def email_settings_put(body: dict = Body(...)) -> dict:
    """Own domains, extra brands, trusted senders (left as they are when not sent) and the look-alike thresholds (``similarity``)."""
    def norm(v):  # noqa: ANN001
        if isinstance(v, str):
            v = v.splitlines()
        return [str(x).strip() for x in v or [] if str(x).strip()]
    sim = body.get("similarity")
    return appsettings.set_email_settings(norm(body.get("own_domains")), norm(body.get("brands")),
                                          sim if isinstance(sim, dict) else None,
                                          norm(body["trusted_senders"]) if "trusted_senders" in body else None)


@router.get("/exceptions")
async def exceptions_get() -> dict:
    from .. import exceptions
    return {"exceptions": [{**e, "said": exceptions.said(e)} for e in exceptions.listed()], "when": list(exceptions.WHEN)}


@router.post("/exceptions")
async def exceptions_add(request: Request, body: dict = Body(...)) -> dict:
    """``{rule, source, when: always | signer | sha256 | file | text, value, note}``."""
    from .. import exceptions
    try:
        new = exceptions.add(body, str(getattr(request.state, "user", "") or ""))
    except exceptions.ExceptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    exceptions.refresh_soon()
    return new


@router.put("/exceptions/{eid}")
async def exceptions_change(eid: str, body: dict = Body(...)) -> dict:
    from .. import exceptions
    try:
        new = exceptions.change(eid, body)
    except exceptions.ExceptionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="There is no such exception") from exc
    exceptions.refresh_soon()
    return new


@router.delete("/exceptions/{eid}")
async def exceptions_remove(eid: str) -> dict:
    from .. import exceptions
    try:
        exceptions.remove(eid)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail="There is no such exception") from exc
    exceptions.refresh_soon()
    return {"removed": eid}


@router.get("/trusted-domains")
async def trusted_domains_get() -> dict:
    return appsettings.trusted_domains()


@router.put("/trusted-domains")
async def trusted_domains_put(body: dict = Body(...)) -> dict:
    """Generic legitimate domains: ``services`` and ``platforms`` (lists or one
    per line), or ``{"restore": true}`` for the built-in defaults."""
    def norm(v):  # noqa: ANN001
        if isinstance(v, str):
            v = v.splitlines()
        return [str(x).strip() for x in v or [] if str(x).strip()]
    return appsettings.set_trusted_domains(norm(body.get("services")), norm(body.get("platforms")),
                                           restore=bool(body.get("restore")))


@router.get("/ml/family")
async def ml_family_status() -> dict:
    """Optional EMBER2024 family model (Machine Learning tab): download state."""
    from ..ml import family_download
    return family_download.status()


@router.post("/ml/family")
async def ml_family_download() -> dict:
    """Start downloading the EMBER2024 family model (459 MB, SHA-256 pinned)."""
    from ..ml import family_download
    return family_download.start()
