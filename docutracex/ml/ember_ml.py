"""Machine Learning tab: EMBER2024 LightGBM detection models.

Static ML classification of PE (Win32 / Win64 / .NET), PDF and ELF files with
the benchmark models published with EMBER2024 (Joyce et al., KDD 2025; Apache
2.0). Features: EMBER feature version 3 (``ember_features``, vendored, exactly
the extractor the models were trained with). For each object it returns

- the model used and its **score** (0–1);
- a verdict only against a **calibrated threshold** (1% false-positive rate on
  the EMBER2024 test set of that file type, ``ember_thresholds.json``) — never
  a fixed 0.5; without a threshold the score is shown "uncalibrated";
- **why**: per-feature contributions (LightGBM's native TreeSHAP,
  ``pred_contrib=True``), summed per feature block and the top features with a
  readable name — hashed buckets are resolved back to this file's own imports,
  exports, section names… that fall in them.

It is a complementary indicator, not a verdict: on EMBER2024's challenge set
(malware no AV detected at first) the PE models' PR AUC drops to 0.47–0.66.
The family / behaviour models are not used: their index → name mapping was
never published.

Runs in a child process with a time limit (``python -m docutracex.ml.ember_ml
FILE…``) so a slow parse or a crash costs only this step. Nothing is executed.
"""

from __future__ import annotations

import hashlib

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

MODEL_TYPES = ("Win32", "Win64", "Dot_Net", "PDF", "ELF", "APK", "PE", "all")
THRESHOLDS_FILE = Path(__file__).with_name("ember_thresholds.json")
LABELS_FILE = Path(__file__).with_name("ember_labels.json")
TAG_KINDS = ("behavior", "packer", "file_property", "exploit", "group")
TAG_MIN_PROB = 0.5
FAMILY_TOP = 3
MAX_BYTES = 256 * 1024 * 1024
TOP_N = 50                 # top features kept (explained); the UI shows 10, then 'Show more'

_FORMAT_LABEL = {"Win32": "PE (Win32)", "Win64": "PE (Win64)", "Dot_Net": ".NET", "PDF": "PDF", "ELF": "ELF",
                 "APK": "APK (Android)"}


def _is_apk(path: Path, head: bytes) -> bool:
    """An Android package: a ZIP holding AndroidManifest.xml (and usually classes.dex)."""
    if head[:4] != b"PK\x03\x04":
        return False
    try:
        import zipfile
        with zipfile.ZipFile(path) as z:
            return "AndroidManifest.xml" in set(z.namelist()[:5000])
    except Exception:  # noqa: BLE001
        return False


def models_dir() -> Path:
    from ..config import settings
    return settings.tools_dir / "ember"


def status() -> dict[str, Any]:
    import importlib.util
    d = models_dir()
    have = [t for t in MODEL_TYPES if (d / f"EMBER2024_{t}.model").is_file()]
    deps = all(importlib.util.find_spec(m) is not None for m in ("lightgbm", "mmh3", "signify", "pefile"))
    tags = [k for k in TAG_KINDS if any((d / "tags" / k).glob("*.txt"))]
    return {"models": have, "dir": str(d), "deps": deps, "tags": tags,
            "family": (d / "EMBER2024_family.model").is_file(),
            "available": deps and bool(have), "calibrated": THRESHOLDS_FILE.is_file()}


def file_type(head: bytes, path: Path) -> str | None:
    """EMBER model family for a file: Win32 / Win64 / Dot_Net / PDF / ELF / APK, or None."""
    if head[:4] == b"\x7fELF":
        return "ELF"
    if _is_apk(path, head):
        return "APK"
    if head[:5] == b"%PDF-" or b"%PDF-" in head[:1024]:
        return "PDF"
    if head[:2] != b"MZ":
        return None
    try:
        import pefile
        pe = pefile.PE(str(path), fast_load=True)
        clr = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14] if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 14 else None
        if clr is not None and clr.VirtualAddress and clr.Size:
            return "Dot_Net"
        return "Win64" if pe.FILE_HEADER.Machine in (0x8664, 0xAA64) else "Win32"
    except Exception:  # noqa: BLE001 - unparseable MZ: still a PE for EMBER
        return "Win32"


# --- feature names (readable) --------------------------------------------------

def feature_names(ex: Any) -> list[tuple[str, str]]:
    """(block, name) for every index of the EMBER v3 vector."""
    out: list[tuple[str, str]] = []
    for fe in ex.features:
        n = fe.name
        if n == "general":
            out += [("general", x) for x in ("file size", "file entropy", "is PE",
                                              "first byte", "second byte", "third byte", "fourth byte")]
        elif n == "histogram":
            out += [("byte histogram", f"byte 0x{i:02x} frequency") for i in range(256)]
        elif n == "byteentropy":
            out += [("byte entropy", f"entropy×byte bin {i // 16},{i % 16}") for i in range(256)]
        elif n == "strings":
            pats = sorted(fe._regexes)
            out += [("strings", x) for x in ("number of strings", "average string length", "printable chars")]
            out += [("strings", f"printable char {chr(32 + i)!r} share") for i in range(96)]
            out += [("strings", "string entropy")]
            out += [("strings", f"strings matching '{p}'") for p in pats]
        elif n == "header":
            base = ["COFF timestamp", "number of sections", "number of symbols", "size of optional header",
                    "pointer to symbol table", "machine", "subsystem", "image version (major)",
                    "image version (minor)", "linker version (major)", "linker version (minor)",
                    "OS version (major)", "OS version (minor)", "subsystem version (major)",
                    "subsystem version (minor)", "size of code", "size of headers", "size of image",
                    "size of initialized data", "size of uninitialized data", "stack reserve",
                    "stack commit", "heap reserve", "heap commit", "entry point address", "base of code",
                    "image base", "section alignment", "header checksum", "number of RVAs and sizes"]
            out += [("header", x) for x in base]
            out += [("header", f"characteristic {c}") for c in fe._image_characteristics]
            out += [("header", f"DLL characteristic {c}") for c in fe._dll_characteristics]
            out += [("header", f"DOS header {m}") for m in fe._dos_members]
        elif n == "section":
            gen = ["number of sections", "zero-size sections", "unnamed sections", "R+X sections",
                   "writable sections", "max section/overlay entropy", "min section/overlay entropy",
                   "max size ratio", "min size ratio", "max virtual size ratio", "min virtual size ratio"]
            out += [("sections", x) for x in gen]
            for what, k in (("section size", 50), ("section virtual size", 50), ("section entropy", 50),
                            ("section characteristic", 50), ("entry-point section", 10)):
                out += [("sections", f"{what} #{i}") for i in range(k)]
            out += [("sections", x) for x in ("overlay size", "overlay size ratio", "overlay entropy")]
        elif n == "imports":
            out += [("imports", "number of imported functions"), ("imports", "number of imported DLLs")]
            out += [("imports", f"imported DLL #{i}") for i in range(256)]
            out += [("imports", f"imported function #{i}") for i in range(1024)]
        elif n == "exports":
            out += [("exports", "export table size")] + [("exports", f"export #{i}") for i in range(128)]
        elif n == "datadirectories":
            for d in fe._name_order:
                out += [("data directories", f"{d} size"), ("data directories", f"{d} address")]
            out += [("data directories", "has relocations"), ("data directories", "has dynamic relocations")]
        elif n == "richheader":
            out += [("rich header", "number of entries")] + [("rich header", f"tool #{i}") for i in range(32)]
        elif n == "authenticode":
            out += [("authenticode", x) for x in ("number of signatures", "self-signed cert",
                                                   "empty program name", "no countersigner", "parse error",
                                                   "chain depth", "latest signing time",
                                                   "signing time − compile time")]
        elif n == "pefilewarnings":
            ws = sorted(fe.warning_ids, key=fe.warning_ids.get)
            out += [("parse warnings", f"pefile warning: {w[:80]}") for w in ws]
            out += [("parse warnings", "number of pefile warnings")]
        else:
            out += [(n, f"{n} #{i}") for i in range(fe.dim)]
    return out


def _bucket(s: str, n: int) -> int:
    import mmh3

    from .hashing import _index
    return _index(mmh3.hash(s.encode("utf-8"), 0, signed=True), n)


def _resolve_hashed(raw: dict[str, Any]) -> dict[str, list[str]]:
    """'imports: imported function #417' → the file's own imports in that bucket."""
    res: dict[str, list[str]] = {}

    def add(key: str, label: str) -> None:
        res.setdefault(key, [])
        if label not in res[key] and len(res[key]) < 6:
            res[key].append(label)

    imps = raw.get("imports") or {}
    for lib, funcs in imps.items():
        add(f"imported DLL #{_bucket(lib.lower(), 256)}", lib.lower())
        for e in funcs:
            add(f"imported function #{_bucket(lib.lower() + ':' + e, 1024)}", f"{lib.lower()}:{e}")
    for e in raw.get("exports") or []:
        add(f"export #{_bucket(e, 128)}", e)
    sec = raw.get("section") or {}
    for s in sec.get("sections") or []:
        nm = s.get("name", "")
        for what in ("section size", "section virtual size", "section entropy"):
            add(f"{what} #{_bucket(nm, 50)}", nm or "(unnamed)")
        for p in s.get("props") or []:
            add(f"section characteristic #{_bucket(nm + ':' + p, 50)}", f"{nm}:{p}")
    if sec.get("entry") is not None:
        add(f"entry-point section #{_bucket(sec['entry'], 10)}", sec["entry"] or "(none)")
    rich = raw.get("richheader") or []
    for i in range(0, len(rich) - 1, 2):
        add(f"tool #{_bucket(str(rich[i]), 32)}", f"comp.id {rich[i]}")
    return res


# --- family / tags (reconstructed label maps) ------------------------------------------

def _model_text(f: Path) -> str:
    """A text booster with LF line ends. LightGBM locates each tree by the byte
    sizes in its ``tree_sizes=`` header, so a file written with CRLF (tag models
    converted on Windows by installs before 1.60.2) fails with "Model format
    error, expect a tree here" — or aborts the process. Read in text mode
    (CRLF → LF) and repair the file on disk once."""
    raw = f.read_bytes()
    if b"\r\n" not in raw:
        return raw.decode("utf-8")
    text = raw.replace(b"\r\n", b"\n").decode("utf-8")
    try:
        f.write_bytes(text.encode("utf-8"))
    except OSError:
        pass
    return text


def _load_extra(mdir: Path, lgb: Any) -> dict[str, Any]:
    """Tag models (one booster per output, text) and the optional family model."""
    extra: dict[str, Any] = {}
    for k in TAG_KINDS:
        files = sorted((mdir / "tags" / k).glob("*.txt"))
        if files:
            extra[k] = [lgb.Booster(model_str=_model_text(f)) for f in files]
    fam = mdir / "EMBER2024_family.model"
    if fam.is_file():
        extra["family"] = lgb.Booster(model_file=str(fam))
    return extra


def _labels(extra: dict[str, Any], X: Any, labels: dict[str, Any]) -> dict[str, Any]:
    """Behaviour / packer / file property / exploit / group tags (probability >=
    TAG_MIN_PROB and a named output) and the top family guesses."""
    out: dict[str, Any] = {}
    for k in TAG_KINDS:
        bs = extra.get(k)
        if not bs:
            continue
        names = (labels.get(k) or {}).get("labels") or {}
        hits = []
        for i, b in enumerate(bs):
            lab = names.get(str(i))
            if not lab:
                continue
            pr = float(b.predict(X)[0])
            if pr >= float(lab.get("threshold", TAG_MIN_PROB)):
                hits.append({"name": lab["name"], "prob": round(pr, 4), "confidence": lab["confidence"],
                             "precision": lab.get("precision")})
        out[k] = sorted(hits, key=lambda h: -h["prob"])
    fam = extra.get("family")
    if fam is not None:
        names = (labels.get("family") or {}).get("labels") or {}
        pr = fam.predict(X)[0]
        top = sorted(range(len(pr)), key=lambda i: -pr[i])[:FAMILY_TOP]
        out["family"] = [{"name": (names.get(str(i)) or {}).get("name") or f"unnamed class #{i}",
                          "prob": round(float(pr[i]), 4),
                          "confidence": (names.get(str(i)) or {}).get("confidence") or "none"} for i in top]
    return out


# --- classification (child process) -----------------------------------------------

def _score_ref(model: str, score: float) -> dict[str, Any] | None:
    try:
        from .dist import score_ref
        return score_ref(model, score)
    except Exception:  # noqa: BLE001
        return None


def _classify(paths: list[str], mdir: str) -> list[dict[str, Any]]:
    try:
        import lightgbm as lgb
        import numpy as np

        from . import ember_features as ef
    except Exception as exc:  # noqa: BLE001  (missing dep, or oscrypto/OpenSSL 3 detection bug)
        hint = (" — run scripts/setup_portable_python.py (installs the patched oscrypto)"
                if "libcrypto" in str(exc) else "")
        return [{"path": p, "status": "not_installed", "detail": f"{type(exc).__name__}: {exc}"[:200] + hint}
                for p in paths]

    thresholds = (json.loads(THRESHOLDS_FILE.read_text()).get("models") or {}) if THRESHOLDS_FILE.is_file() else {}
    ex = ef.PEFeatureExtractor()
    names = feature_names(ex)
    boosters: dict[str, Any] = {}
    try:
        extra = _load_extra(Path(mdir), lgb)
        label_maps = (json.loads(LABELS_FILE.read_text()).get("models") or {}) if LABELS_FILE.is_file() else {}
    except Exception:  # noqa: BLE001  (optional layer)
        extra, label_maps = {}, {}
    out = []
    for p in paths:
        rec: dict[str, Any] = {"path": p}
        try:
            path = Path(p)
            data = path.read_bytes()[:MAX_BYTES]
            ftype = file_type(data[:4096], path)
            if ftype is None:
                out.append({**rec, "status": "unsupported", "detail": "not a PE, PDF, ELF or APK file"})
                continue
            chain = [ftype] + (["PE"] if ftype in ("Win32", "Win64", "Dot_Net") else []) + ["all"]
            model = next((m for m in chain if (Path(mdir) / f"EMBER2024_{m}.model").is_file()), "all")
            mfile = Path(mdir) / f"EMBER2024_{model}.model"
            if not mfile.is_file():
                out.append({**rec, "status": "no_model", "file_type": ftype,
                            "detail": f"model EMBER2024_{ftype} (or _all) not provisioned in {mdir}"})
                continue
            b = boosters.get(model) or boosters.setdefault(model, lgb.Booster(model_file=str(mfile)))
            raw = ex.raw_features(data)
            vec = ex.process_raw_features(raw)
            nf = b.num_feature()
            if nf not in (ef.PE_DIM, ef.NON_PE_DIM) or nf > len(vec):
                out.append({**rec, "status": "error", "file_type": ftype, "model": model,
                            "detail": f"feature mismatch: model expects {nf}, extractor v{ef.FEATURE_VERSION} "
                                      f"gives {len(vec)}"})
                continue
            X = vec[:nf].reshape(1, -1)
            score = float(b.predict(X)[0])
            contrib = b.predict(X, pred_contrib=True)[0]           # nf values + bias
            prox: dict[str, Any] = {}
            try:                                                   # leaves: similarity across cases + support
                from . import proximity
                leaves = np.asarray(b.predict(X, pred_leaf=True)[0], dtype=np.int64)
                prox = {"_leaves": proximity.pack(leaves)}
                from .dist import atypical
                imp = _important(b, model)
                aty = atypical(f"EMBER2024_{model}", vec, imp, names)
                if aty:
                    aty["atypical"] = aty["share"] >= ATYPICAL_SHARE
                    prox["atypicality"] = aty
            except Exception:  # noqa: BLE001  (an extra, never the score)
                pass
            th = (thresholds.get(model) or {}).get("threshold_fpr_0.01")
            blocks: dict[str, float] = {}
            for i in range(nf):
                blocks[names[i][0]] = blocks.get(names[i][0], 0.0) + float(contrib[i])
            hashed = _resolve_hashed(raw)
            order = np.argsort(-np.abs(contrib[:nf]))[:TOP_N]
            top = []
            for i in order:
                if contrib[i] == 0:
                    continue
                blk, nm = names[i]
                top.append({"block": blk, "feature": nm, "value": float(vec[i]),
                            "contribution": float(contrib[i]), "matches": hashed.get(nm, [])})
                try:                                       # how typical among EMBER2024 test files
                    from .dist import feature_ref
                    ref = feature_ref(f"EMBER2024_{model}", int(i), float(vec[i]), nm)
                    if ref:
                        top[-1]["ref"] = ref
                except Exception:  # noqa: BLE001
                    pass
            try:                                           # plain words + where it is in the file
                from .explain import explain_top
                explain_top(top, data, raw)
            except Exception:  # noqa: BLE001
                pass
            out.append({**rec, "status": "ok", "file_type": ftype, "format": _FORMAT_LABEL.get(ftype, ftype),
                        "model": f"EMBER2024_{model}", "score": round(score, 6),
                        "threshold": th, "calibrated": th is not None,
                        "verdict": (None if th is None else ("above threshold" if score >= th else "below threshold")),
                        "metrics": {k: v for k, v in (thresholds.get(model) or {}).items()
                                    if k in ("tpr_at_fpr_0.01", "roc_auc", "challenge_detected_at_1pct_fpr")},
                        "bias": float(contrib[-1]),
                        "blocks": dict(sorted(blocks.items(), key=lambda kv: -abs(kv[1]))),
                        "top_features": top, "feature_version": ef.FEATURE_VERSION, **prox,
                        "score_ref": _score_ref(f"EMBER2024_{model}", score),
                        # tag/family models were trained on malware only: shown only when
                        # the detector puts the object above its threshold
                        "labels": (_labels(extra, X, label_maps)
                                   if extra and th is not None and score >= th else {})})
        except Exception as exc:  # noqa: BLE001
            out.append({**rec, "status": "error", "detail": f"{type(exc).__name__}: {exc}"[:300]})
    return out


def classify(paths: list[Path], timeout: int | None = None) -> list[dict[str, Any]]:
    """Classify files in a child process. One record per path (same order)."""
    from ..config import tmo
    st = status()
    if not st["deps"]:
        return [{"path": str(p), "status": "not_installed",
                 "detail": "lightgbm / mmh3 / signify not installed in the portable Python"} for p in paths]
    if not st["models"]:
        return [{"path": str(p), "status": "no_model",
                 "detail": f"EMBER2024 models not provisioned ({st['dir']}) — run install.py"} for p in paths]
    if not paths:
        return []
    try:
        r = subprocess.run([sys.executable, "-m", "docutracex.ml.ember_ml", str(models_dir()), *map(str, paths)],
                           capture_output=True, text=True, timeout=timeout or tmo(60 + 10 * len(paths)),
                           cwd=str(Path(__file__).resolve().parents[2]))
    except subprocess.TimeoutExpired:
        return [{"path": str(p), "status": "timeout", "detail": "classification timed out"} for p in paths]
    try:
        res = json.loads(r.stdout)
    except ValueError:
        err = (r.stderr or "").strip().splitlines()[-1:] or [f"exit {r.returncode}"]
        return [{"path": str(p), "status": "error", "detail": err[0][:300]} for p in paths]
    return res


# (the child entry point is at the end of the module: everything above must be defined)


# --- case integration ----------------------------------------------------------------

MAX_OBJECTS = 60
_MAGIC = (b"MZ", b"\x7fELF", b"%PDF-")


def _supported(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(1024)
    except OSError:
        return False
    return head[:2] == b"MZ" or head[:4] == b"\x7fELF" or b"%PDF-" in head or _is_apk(path, head)


def targets(root: Path, original: Path, nested_tree: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every object of the case the models can score: the original and each
    nested child (unpacked / debloated / decrypted / extracted) that is a PE,
    PDF or ELF — ``{label, path, stored_path, sha256}``, unique by sha256."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    if _supported(original):
        try:
            osha = hashlib.sha256(original.read_bytes()).hexdigest()
        except OSError:
            osha = ""
        out.append({"label": original.name, "path": str(original), "stored_path": "", "chain": "", "sha256": osha})

    def walk(nodes: list[dict[str, Any]], chain: str) -> None:
        for n in nodes or []:
            name = n.get("filename") or ""
            here = f"{chain} › {name}" if chain else name
            sp = n.get("stored_path") or ""
            sha = n.get("sha256") or ""
            p = root / sp if sp else None
            if p is not None and p.is_file() and (not sha or sha not in seen) and _supported(p):
                seen.add(sha)
                out.append({"label": f"nested › {here}", "path": str(p), "stored_path": sp, "sha256": sha,
                            "chain": here, "recipe": n.get("recipe") or []})
            walk(n.get("children") or [], here)

    walk(nested_tree, "")
    return out[:MAX_OBJECTS]


def finding_for(item: dict[str, Any]) -> dict[str, Any] | None:
    """The finding an ML result becomes once the analyst marks it (triage-only
    until then, like YARA). Detail is stable across re-runs (stable id)."""
    if item.get("status") != "ok":
        return None
    sc, th = item["score"], item.get("threshold")
    if th is None:
        sev, verdict = "low", "uncalibrated"
    elif sc >= th:
        sev, verdict = "medium", f"above the 1% FPR threshold ({th:.4f})"
    else:
        sev, verdict = "info", f"below the 1% FPR threshold ({th:.4f})"
    return {"tool": "ml", "rule": f"ml:{item['model']}", "severity": sev,
            "detail": f"{item['model']} ({item.get('format', '')}): score {sc:.4f} — {verdict}",
            "location": item.get("label") or "", "evidence": ", ".join(
                f"{t.get('plain') or t['feature']} ({t['contribution']:+.2f})" for t in (item.get("top_features") or [])[:5])}


def help_data() -> dict[str, Any]:
    """Per-model metrics and label-map summary for the tab's Help page."""
    out: dict[str, Any] = {"models": {}, "labels": {}}
    try:
        th = json.loads(THRESHOLDS_FILE.read_text()).get("models") or {}
        for k, v in th.items():
            out["models"][k] = {x: v.get(x) for x in ("threshold_fpr_0.01", "tpr_at_fpr_0.01", "tpr_at_fpr_0.001",
                                                      "roc_auc", "challenge_detected_at_1pct_fpr", "challenge_n")}
    except (OSError, ValueError):
        pass
    try:
        lm = json.loads(LABELS_FILE.read_text()).get("models") or {}
        for k, v in lm.items():
            labs = list((v.get("labels") or {}).values())
            if k == "family":   # well-known families first, then the most consistent ones
                known = ("berbew", "puce", "cosmu", "expiro", "mirai", "metasploit", "glupteba", "xmrig", "nitol",
                         "upatre", "stealc", "wapron", "virut", "sality", "emotet", "qakbot", "agenttesla", "formbook",
                         "remcos", "asyncrat", "njrat", "lokibot", "gafgyt", "tofsee", "ramnit", "vobfus")
                hi = [x for x in labs if x.get("confidence") == "high"]
                names = {x["name"] for x in hi}
                labs_sorted = [n for n in known if n in names] + [
                    x["name"] for x in sorted(hi, key=lambda x: -(x.get("agreement", 0) * x.get("purity", 0)))
                    if x["name"] not in known]
                out["labels"][k] = {"outputs": v.get("outputs"), "named": len(labs), "high": labs_sorted[:40],
                                    "medium": [], "high_count": len(hi)}
                continue
            out["labels"][k] = {"outputs": v.get("outputs"), "named": len(labs),
                                "high": sorted(x["name"] for x in labs if x.get("confidence") == "high")[:40],
                                "medium": sorted(x["name"] for x in labs if x.get("confidence") == "medium")[:40]}
    except (OSError, ValueError):
        pass
    return out


def _classify_parallel(paths: list[Path]) -> list[dict[str, Any]]:
    """classify() in a few child processes at once (each loads the models once)
    when there are enough objects to pay for it; same order as ``paths``."""
    from ..objects import workers
    n = workers(len(paths), 3) if len(paths) >= 6 else 1
    if n <= 1:
        return classify(paths)
    from concurrent.futures import ThreadPoolExecutor
    size = -(-len(paths) // n)
    chunks = [paths[i:i + size] for i in range(0, len(paths), size)]
    with ThreadPoolExecutor(max_workers=len(chunks)) as ex:      # each thread waits on its own child process
        parts = list(ex.map(classify, chunks))
    return [r for part in parts for r in part]


ATYPICAL_SHARE = 0.05        # >= 5 % of the top features unlike both classes (real PEs measured: 0-1 %; synthetic stubs: 6-7 %)
_IMPORTANT: dict[str, list[int]] = {}


def _important(booster: Any, key: str, n: int = 200) -> list[int]:
    """The features the model splits on most (total gain)."""
    import numpy as np
    if key not in _IMPORTANT:
        gain = booster.feature_importance(importance_type="gain")
        _IMPORTANT[key] = [int(i) for i in np.argsort(-gain)[:n] if gain[i] > 0]
    return _IMPORTANT[key]


def chain_summary(items: list[dict[str, Any]]) -> dict[str, Any] | None:
    """The highest score of the case and the stage it comes from: in a loader
    chain the final stage is what matters, the loader often looks innocent."""
    ok = [x for x in items if x.get("status") == "ok" and x.get("score") is not None]
    if not ok:
        return None
    top = max(ok, key=lambda x: x["score"])
    orig = next((x for x in ok if not x.get("stored_path")), None)
    return {"max_score": top["score"], "object": top.get("label", ""), "stored_path": top.get("stored_path", ""),
            "verdict": top.get("verdict"), "depth": (top.get("label") or "").count("›"),
            "original_score": orig["score"] if orig else None,
            "from_stage": bool(orig) and top is not orig and top["score"] > (orig["score"] or 0)}


def analyze_case(root: Path, original: Path, nested_tree: list[dict[str, Any]],
                 only: set[str] | None = None) -> dict[str, Any]:
    """The Machine Learning module result for a case. ``only`` = object ids
    (``original`` / path relative to the case folder) to score."""
    st = status()
    res: dict[str, Any] = {"module": "ml", "status": "ok", "engine": "EMBER2024 · LightGBM",
                           "models": st["models"], "calibrated": st["calibrated"], "items": [], "findings": [],
                           "tag_models": st["tags"], "family_model": st["family"],
                           "triage_only": True}
    res["help"] = help_data()
    tg = targets(root, original, nested_tree)
    if only is not None:
        tg = [t for t in tg if (t.get("stored_path") or "original") in only]
    if not tg:
        res["status"] = "not_applicable"
        res["detail"] = "no PE, PDF, ELF or APK object in this case"
        return res
    # One child process scores every object at once (models loaded once), so there
    # is no per-object timing here: just say what is being scored.
    try:
        from ..analyze import step_progress_reporter
        names = ", ".join(t.get("label", "") for t in tg[:3]) + ("…" if len(tg) > 3 else "")
        step_progress_reporter()(f"scoring {len(tg)} object(s) · {names}")
    except Exception:  # noqa: BLE001
        pass
    results = _classify_parallel([Path(t["path"]) for t in tg])
    for t, r in zip(tg, results):
        item = {**{k: v for k, v in t.items() if k != "path"}, **{k: v for k, v in r.items() if k != "path"}}
        f = finding_for(item)
        if f:
            from ..findings import finding_id
            item["finding_id"] = finding_id(f["tool"], f["rule"], f["location"], f["detail"])
            res["findings"].append(f)
        res["items"].append(item)
    try:
        from .. import isolation
        from ..config import settings
        from .proximity import similar_and_index
        if isolation.inside():                         # the index of every case is not visible here
            keys = ("sha256", "label", "model", "score", "_leaves")
            isolation.pending(Path(root), "ml", [{k: x[k] for k in keys if k in x} for x in res["items"] if x.get("_leaves")])
            for x in res["items"]:
                x.pop("_leaves", None)
        else:
            similar_and_index(Path(settings.cases_dir), Path(root).name, res["items"])
    except Exception:  # noqa: BLE001
        for x in res["items"]:
            x.pop("_leaves", None)
    res["items"].sort(key=lambda x: -(x.get("score") if x.get("score") is not None else -1))
    res["chain"] = chain_summary(res["items"])
    res["counts"] = {"objects": len(res["items"]),
                     "scored": sum(1 for x in res["items"] if x.get("status") == "ok"),
                     "findings": 0}       # triage-only: not counted until marked
    if not any(x.get("status") == "ok" for x in res["items"]):
        res["status"] = next((x.get("status") for x in res["items"]), "error")
        res["detail"] = next((x.get("detail") for x in res["items"] if x.get("detail")), "")
    return res


if __name__ == "__main__":
    sys.stdout.write(json.dumps(_classify(sys.argv[2:], sys.argv[1]), default=float))
