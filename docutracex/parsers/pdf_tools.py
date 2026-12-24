"""PDF tools and DocuTraceX's own PDF rules, alongside the raw-scan PDF parser.

Own object parser (``pdf_objects``): objects, streams and filters, object
streams, versions, pdfid-style counts, peepdf-style triggers / actions /
elements / CVEs, pdf-parser-style dumps, JavaScript, URIs, /Launch, embedded
files. It replaced pdfid and pdf-parser (retired after the real-sample corpus);
peepdf still runs beside it and is compared with it (``compare``).

Tools (separate processes, time limits, raw output kept):
- peepdf-3 (GPL-3.0, run as a tool): per-version objects, triggers
  (/OpenAction, /AA, /Names), actions (/JS, /Launch...), suspicious elements
  and the CVEs it associates with them. Run with -m (no automatic JavaScript
  execution) on a copy in a temp folder, so it writes nothing next to the case.
- pyhanko: digital signatures (signer, time, coverage of the file).
- QR codes: pages rendered by pdfium and decoded with zxing-cpp (pdf_qr.py).

Own rules: forms submitting data to external URLs (credential phishing),
/Launch commands, incremental updates that add active content or change a
signed file, phishing-lure layout (short text + link/QR), encrypted with an
empty user password, QR codes pointing to URLs.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any

from .. import quiet, toolrun
from ..config import tmo
from ..logging_config import get_logger
from . import pdf, pdf_rules

log = get_logger(__name__)

_ACTIVE = (b"/JS", b"/JavaScript", b"/OpenAction", b"/AA", b"/Launch", b"/EmbeddedFile",
           b"/SubmitForm", b"/GoToR", b"/RichMedia", b"/XFA")
_OBJ_RE = re.compile(rb"(\d+)\s+(\d+)\s+obj\b(.*?)\bendobj", re.DOTALL)
_SCAN_BOUND = 30 * 1024 * 1024


def _finding(rule: str, severity: str, detail: str, location: str = "pdf", evidence: str = "") -> dict:
    return {"tool": "pdftools", "rule": rule, "severity": severity, "detail": detail,
            "location": location, "evidence": evidence[:2000]}


def _py(target: str, args: list[str], shown: str, script: bool = False, timeout: int = 180,
        cwd: Path | None = None) -> dict[str, Any]:
    return toolrun.run(quiet.python_tool_cmd(target, args, script), shown, timeout=timeout,
                       cwd=cwd, extra_env=toolrun.with_package_path())


# --- tools ---------------------------------------------------------------------------

def _peepdf(path: Path, res: dict[str, Any]) -> None:
    work = Path(tempfile.mkdtemp(prefix="dtx_peepdf_"))
    try:
        copy = work / path.name
        shutil.copyfile(path, copy)
        rec = _py("peepdf", ["-f", "-l", "-g", "-j", "-m", copy.name], f"peepdf -f -l -g -j -m {path.name}",
                  timeout=tmo(240), cwd=work)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    res["tools"]["peepdf"] = rec
    # bhd1Sl5iFX
    out = rec.get("output") or ""
    start = out.find("{")
    try:
        data = json.loads(out[start:]) if start >= 0 else {}
    except ValueError:
        data = {}
    pa = data.get("peepdf_analysis") or {}
    versions = []
    cves: list[tuple[str, str]] = []
    for adv in pa.get("advanced") or []:
        vi = adv.get("version_info") or {}
        sus = vi.get("suspicious_elements") or {}
        versions.append({
            "version": vi.get("version_number"), "type": vi.get("version_type"),
            "objects": len(vi.get("objects") or []), "js_objects": vi.get("js_objects") or [],
            "triggers": sus.get("triggers") or {}, "actions": sus.get("actions") or {},
            "elements": [e.get("name") for e in sus.get("elements") or []],
            "urls": sus.get("urls") or [],
        })
        for e in (sus.get("elements") or []) + (sus.get("js_vulns") or []):
            for cve in e.get("vuln_cve_list") or []:
                cves.append((e.get("name", ""), cve))
    res["peepdf"] = {"basic": {k: (pa.get("basic") or {}).get(k) for k in
                               ("pdf_version", "num_objects", "num_streams", "updates", "linearized", "errors")},
                     "versions": versions, "cves": sorted({f"{c} ({n})" for n, c in cves})}
    own = set((res.get("structure") or {}).get("cve_ids") or [])
    theirs = {c for _, c in cves}
    res.setdefault("compare", {})["peepdf"] = {"both": sorted(own & theirs), "only_peepdf": sorted(theirs - own),
                                               "only_docutracex": sorted(own - theirs)}
    if theirs - own:
        cves = [(n, c) for n, c in cves if c not in own]
        res["findings"].append(_finding("peepdf_known_cve", "high" if any("/" not in str(n) for n, _c in cves) else "low",
                                        f"peepdf associates {len(set(c for _, c in cves))} known CVE(s) "
                                        "with elements of this PDF", "peepdf",
                                        "\n".join(sorted({f"{c}: {n}" for n, c in cves}))[:1500]))


# iOA1JtNL0m
def _structure(data: bytes, res: dict[str, Any]) -> None:
    """Own object parser (peepdf / pdfid / pdf-parser in DocuTraceX code)."""
    from . import pdf_objects
    try:
        st = pdf_objects.analyze(data)
    except Exception as exc:  # noqa: BLE001  (never let the parser break the PDF analysis)
        res["structure_error"] = str(exc)[:300]
        return
    res["structure"] = st
    # a JavaScript call that only exploits make, or just a feature that once had a flaw (every scan has JBIG2)
    calls = [c for c in st["cves"] if "(/" not in c]
    parts = [c for c in st["cves"] if "(/" in c]
    if calls:
        res["findings"].append(_finding("pdf_known_cve", "high", f"JavaScript calls of {len(calls)} known Acrobat exploit(s)",
                                        "structure", "\n".join(calls)))
    if parts:
        res["findings"].append(_finding("pdf_cve_element", "low", "has parts of a kind that had flaws in old versions of Acrobat "
                                        "(they are ordinary by themselves)", "structure", "\n".join(parts)))
    if st["counts"].get("after_last_eof"):
        res["findings"].append(_finding("data_after_eof", "medium" if st["counts"]["after_last_eof"] > 256 else "low",
                                        f"{st['counts']['after_last_eof']} byte(s) after the last %%EOF "
                                        "(appended data)", "structure"))
    if st["hidden_in_objstm"]:
        res["findings"].append(_finding("active_content_in_object_stream", "medium",
                                        "Active content (actions / JavaScript) packed inside compressed object "
                                        "streams, where byte scanners do not see it", "structure",
                                        "objects " + ", ".join(map(str, st["hidden_in_objstm"][:30]))))


def _signatures(path: Path, res: dict[str, Any]) -> None:
    sigs: list[dict[str, Any]] = []
    try:
        from pyhanko.pdf_utils.reader import PdfFileReader
        with path.open("rb") as fh:
            reader = PdfFileReader(fh, strict=False)
            for s in reader.embedded_signatures:
                rec: dict[str, Any] = {"field": s.field_name}
                try:
                    rec["signer"] = s.signer_cert.subject.human_friendly
                    rec["issuer"] = s.signer_cert.issuer.human_friendly
                except Exception:  # noqa: BLE001
                    pass
                try:
                    ts = s.self_reported_timestamp
                    rec["signing_time"] = ts.isoformat() if ts else None
                except Exception:  # noqa: BLE001
                    pass
                try:
                    rec["coverage"] = str(s.evaluate_signature_coverage()).split(".")[-1]
                except Exception as exc:  # noqa: BLE001
                    rec["coverage"] = f"unknown ({exc})"
                sigs.append(rec)
    except Exception as exc:  # noqa: BLE001
        res["signature_error"] = str(exc)
    res["signatures"] = sigs
    for s in sigs:
        if s.get("coverage") and "ENTIRE_FILE" not in s["coverage"]:
            res["findings"].append(_finding(
                "signature_not_covering_file", "medium",
                f"Signature '{s.get('field')}' does not cover the whole file "
                f"(content added after signing)", "signatures",
                f"signer: {s.get('signer', '?')}\ncoverage: {s['coverage']}"))


def _qr(path: Path, res: dict[str, Any]) -> None:
    rec = toolrun.run([sys.executable, "-m", "docutracex.parsers.pdf_qr", str(path)],
                      f"pdf_qr (pdfium + zxing-cpp) {path.name}", timeout=tmo(180),
                      extra_env=toolrun.with_package_path())
    try:
        data = json.loads(rec.get("output") or "{}")
    except ValueError:
        data = {"error": rec.get("error") or "no output"}
    res["qr"] = data.get("codes") or []
    if data.get("error") or rec.get("error"):
        res["qr_error"] = data.get("error") or rec.get("error")


# --- own rules -------------------------------------------------------------------------

def _rules(data: bytes, pdf_res: dict[str, Any], res: dict[str, Any]) -> None:
    # Forms submitting data to an external URL (credential phishing).
    for m in re.finditer(rb"/SubmitForm.{0,300}?/F\s*(?:<<.{0,200}?)?\(([^)]{4,500})\)", data, re.DOTALL):
        target = m.group(1).decode("latin-1", "replace")
        if re.match(r"(?i)https?://|mailto:", target):
            res["findings"].append(_finding("form_submits_externally", "medium",
                                            "Form submits its fields to an external URL (credential phishing)",
                                            "AcroForm", target))
    for m in re.finditer(rb"<submit\b[^>]*target=\"([^\"]+)\"", data, re.IGNORECASE):
        res["findings"].append(_finding("form_submits_externally", "high",
                                        "XFA form submits its fields to an external URL",
                                        "XFA", m.group(1).decode("latin-1", "replace")))
    # /Launch with a command line.
    for m in re.finditer(rb"/Launch.{0,400}?/F\s*\(([^)]{1,300})\)(?:.{0,200}?/P\s*\(([^)]{0,500})\))?", data, re.DOTALL):
        prog = m.group(1).decode("latin-1", "replace")
        params = (m.group(2) or b"").decode("latin-1", "replace")
        sev = "high"
        res["findings"].append(_finding("launch_command", sev,
                                        f"/Launch runs '{prog}'", "Launch action",
                                        f"{prog} {params}".strip()))
    # Incremental updates: what each update adds.
    parts = re.split(rb"%%EOF", data)
    revisions = []
    offset_signed = False
    for i, seg in enumerate(parts[:-1] if len(parts) > 1 else parts):
        objs = [(m.group(1).decode(), m.group(3)) for m in _OBJ_RE.finditer(seg)]
        active = sorted({t.decode() for _, body in objs for t in _ACTIVE if pdf._count(body.split(b"stream", 1)[0], t)})
        signed = any(b"/ByteRange" in body for _, body in objs)
        revisions.append({"revision": i, "objects": len(objs), "active": active, "signed": signed})
        if i > 0 and active:
            res["findings"].append(_finding(
                "update_adds_active_content", "high" if {"/JS", "/JavaScript", "/Launch"} & set(active) else "low",
                f"Incremental update #{i} adds active content: {', '.join(active)}",
                f"revision {i}", ", ".join(o for o, _ in objs[:30])))
        if i > 0 and offset_signed:
            res["findings"].append(_finding(
                "modified_after_signing", "medium",
                f"Incremental update #{i} after a signed revision (shadow attack / later edit)",
                f"revision {i}", f"{len(objs)} object(s) in the update"))
        offset_signed = offset_signed or signed
    res["revisions"] = revisions
    # Phishing lure: little text, a link or QR, few pages.
    pages = pdf_res.get("page_count") or 0
    text_len = pdf_res.get("text_length")
    if text_len is None:
        text_len = len(pdf_res.get("text_sample") or "")
    # the links the reader can click; the addresses found in the bytes (metadata, colour profiles) only when the pages cannot be read
    read = pdf_res.get("_links")
    uris = read if read is not None else pdf_res.get("uris") or []
    if 0 < pages <= 2 and text_len < 400 and (uris or res.get("qr")):
        res["findings"].append(_finding(
            "phishing_lure_layout", "medium",
            f"Phishing-lure layout: {pages} page(s), {text_len} chars of text and a link/QR",
            "pdf", "\n".join(uris[:5] + [c.get("text", "") for c in res.get("qr", [])][:5])))
    # Encrypted with an empty user password (encryption used only to evade scanners).
    if pdf_res.get("encrypted"):
        try:
            from pypdf import PdfReader
            r = PdfReader(str(pdf_res.get("_path")), strict=False) if pdf_res.get("_path") else None
            if r is not None and r.is_encrypted and r.decrypt("") != 0:
                res["findings"].append(_finding("encrypted_empty_password", "low",
                                                "Encrypted, but it opens without a password (how printing or copying is restricted; "
                                                "it also hides the content from scanners)", "Encrypt"))
        except Exception:  # noqa: BLE001
            pass


def analyze(original_path: Path, pdf_res: dict[str, Any] | None = None) -> dict[str, Any]:
    res: dict[str, Any] = {"module": "pdftools", "status": "ok", "tools": {}, "findings": [],
                           "signatures": [], "qr": [], "revisions": []}
    try:
        with original_path.open("rb") as fh:
            data = fh.read(_SCAN_BOUND)
    except OSError as exc:
        res["status"] = "error"
        res["error"] = str(exc)
        return res
    _structure(data, res)
    _peepdf(original_path, res)
    _signatures(original_path, res)
    _qr(original_path, res)
    pdf_res = dict(pdf_res or {})
    res["links"] = pdf_rules.analyze(original_path, pdf_res, res.get("qr") or [],
                                     lambda rule, sev, detail, loc, ev: res["findings"].append(_finding(rule, sev, detail, loc, ev)))
    links = None if pdf_res.get("links_error") else [x["url"] for x in res["links"]["links"]]
    _rules(data, {**pdf_res, "_path": str(original_path), "_links": links}, res)
    res["counts"] = {"findings": len(res["findings"])}
    if res["findings"]:
        res["status"] = "ok_with_findings"
    return res
