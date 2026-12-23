"""Child process: Cobalt Strike beacon configuration with Fox-IT's dissect.cobaltstrike (MIT).

Run by ``docutracex.c2.cobalt_dissect`` as ``python _dissect_worker.py <file> <all_xor 0|1>`` so a slow
or crashing parse never takes the analysis down (and gets a timeout). Prints one JSON object.

STATIC ONLY: uses ``BeaconConfig`` (file parsing) and ``C2Profile`` (rebuilds the malleable profile
text from the config). ``dissect.cobaltstrike.client`` / ``pcap`` — which talk to a team server or
read network captures — are never imported.
"""

from __future__ import annotations

import json
import logging
import sys


def _plain(v):
    if isinstance(v, (bytes, bytearray)):
        b = bytes(v).rstrip(b"\x00")
        try:
            s = b.decode("ascii")
            if s and s.isprintable():
                return s
        except UnicodeDecodeError:
            pass
        return b.hex()
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    if isinstance(v, dict):
        return {str(k): _plain(x) for k, x in v.items()}
    if isinstance(v, (int, float, str, bool)) or v is None:
        return v
    return str(v)


def _guardrail(g) -> dict:
    """Guardrails (CS 4.8+): what the beacon is keyed to. ``key`` = the
    environment value dissect recovered (user / computer / domain / IP the
    payload only runs on) — the target, not the operator."""
    names = {5: "user", 6: "computer", 7: "domain", 8: "local IP", 9: "payload checksum"}
    opts = [names.get(int(s.option), str(s.option)) for s in g.settings]
    key = g.payload_xor_key
    return {"options": [o for o in opts if o != "payload checksum"],
            "key": key.decode("utf-8", "replace") if isinstance(key, bytes) else key,
            "checksum": g.checksum}


def _pem(der: bytes) -> str:
    import base64
    b64 = base64.b64encode(der).decode()
    return "-----BEGIN PUBLIC KEY-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) \
        + "\n-----END PUBLIC KEY-----"


def _evasion_settings(fh):
    """Same results as dissect's ``iter_find_evasion_settings`` (Cobalt Strike 4.11+ ``transform-obfuscate``), which
    parses three structures at every byte of the file: 90 % of the time spent on a clean DLL. The conditions
    are checked here on the whole file at once, and only the offsets that meet them are parsed."""
    import io

    import numpy as np
    from dissect.cobaltstrike import obfuscate as ob_mod
    pos = fh.seek(0, io.SEEK_END)
    fh.seek(0)
    data = fh.read()
    size = min(pos, len(data))
    hits: list[tuple[int, int]] = []
    for order, (flags, sizes, length) in enumerate((
            ((0, 2, 4), 6, 14), ((0, 2, 4, 6), 12, 20))):
        n = size - length - 16 + 1                         # offsets where both structures fit
        for a in range(0, max(n, 0), 1 << 20):
            b = min(n, a + (1 << 20))
            raw = np.frombuffer(data, dtype=np.uint8, count=b - a + length + 16 - 1, offset=a)
            m = b - a

            def u16(o, raw=raw, m=m):
                return raw[o:o + m].astype(np.uint16) | raw[o + 1:o + 1 + m].astype(np.uint16) << 8

            def u32(o, at, raw=raw):
                return sum(raw[at + o + k].astype(np.int64) << 8 * k for k in range(4))
            ok = np.ones(m, dtype=bool)
            for o in flags:
                ok &= u16(o) <= 1
            at = np.flatnonzero(ok)
            if not at.size:
                continue
            top, payload = u32(sizes, at), u32(sizes + 4, at)
            kind, key, original, inner = (u32(length + 4 * k, at) for k in range(4))
            good = ((kind <= 4) & ((key == 0) | (key >= 8) & (key <= 2048)) & (inner > 0) & (original > 0)
                    & (payload - 16 - key == inner) & (top >= np.maximum(original, inner)))
            hits += [(a + int(i), order) for i in at[good]]
    for i, order in sorted(hits):
        cls = (ob_mod.StageEvasionSettingsV1, ob_mod.StageEvasionSettingsV2)[order]
        fh.seek(i)
        ev = cls(fh)
        ob = ob_mod.StageObfuscateSettings(fh)
        offset = fh.tell() - len(ob)
        if ob_mod.ObfuscatedBeacon._is_valid_obfuscated_stage(ev, ob):
            yield ev, offset


def _faster() -> None:
    """Use the search above where the installed version has the same function (and numpy is there)."""
    try:
        import numpy  # noqa: F401
        from dissect.cobaltstrike import obfuscate, stage
        if hasattr(stage, "iter_find_evasion_settings") and hasattr(obfuscate, "StageEvasionSettingsV2"):
            stage.iter_find_evasion_settings = _evasion_settings
    except Exception:  # noqa: BLE001  (another version of the library: its own search)
        pass


def main() -> None:
    logging.basicConfig(level=logging.ERROR)
    path, all_xor = sys.argv[1], sys.argv[2:3] == ["1"]
    try:
        from dissect.cobaltstrike.beacon import BeaconConfig, sha256sum_pubkey
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"status": "not_installed", "error": str(exc)}))
        return
    _faster()
    try:
        from importlib.metadata import version
        lib = version("dissect.cobaltstrike")
    except Exception:  # noqa: BLE001
        lib = ""
    try:
        with open(path, "rb") as fh:
            b = BeaconConfig.from_file(fh, all_xor_keys=all_xor)
    except ValueError as exc:
        print(json.dumps({"status": "nothing", "lib": lib, "error": str(exc)}))
        return
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"status": "error", "lib": lib, "error": f"{type(exc).__name__}: {exc}"}))
        return

    try:
        settings = dict(b.settings)
    except Exception:  # noqa: BLE001  (a pretty function choked: raw values)
        settings = dict(b.raw_settings)
    profile = ""
    try:
        from dissect.cobaltstrike.c2profile import C2Profile
        profile = C2Profile.from_beacon_config(b).as_text()
    except Exception as exc:  # noqa: BLE001
        profile = f"(profile could not be rebuilt: {type(exc).__name__}: {exc})"

    def safe(fn):
        try:
            return fn()
        except Exception:  # noqa: BLE001
            return None

    out = {
        "status": "found", "lib": lib,
        "domain_uri_pairs": safe(lambda: [list(p) for p in b.domain_uri_pairs]) or [],
        "domains": safe(lambda: b.domains) or [], "uris": safe(lambda: b.uris) or [],
        "submit_uri": safe(lambda: b.submit_uri), "port": safe(lambda: b.port),
        "protocol": safe(lambda: b.protocol), "watermark": safe(lambda: b.watermark),
        "is_trial": safe(lambda: b.is_trial), "version": safe(lambda: str(b.version)),
        "sleeptime": safe(lambda: b.sleeptime), "jitter": safe(lambda: b.jitter),
        "killdate": safe(lambda: b.killdate),
        "pubkey_sha256": safe(lambda: sha256sum_pubkey(b.public_key)) if safe(lambda: b.public_key) else None,
        "xorkey": b.xorkey.hex() if b.xorkey else None, "xorencoded": b.xorencoded,
        "architecture": b.architecture, "pe_compile_stamp": b.pe_compile_stamp,
        "pe_export_stamp": b.pe_export_stamp, "stages": list(b.stages or []),
        "guardrails": str(b.guardrails)[:300] if b.guardrails else None,
        "guardrail": safe(lambda: _guardrail(b.guardrails)) if b.guardrails else None,
        "pubkey_pem": safe(lambda: _pem(b.public_key)) if safe(lambda: b.public_key) else None,
        "modifications": str(b.modifications) if b.modifications else None,
        "settings": settings, "profile": profile,
    }
    print(json.dumps(_plain(out)))


if __name__ == "__main__":
    main()
