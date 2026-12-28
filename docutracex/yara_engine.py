"""YARA rule engine: a rule store, a compiled ruleset and a scanner.

Rules reach the store three ways: an HTTP upload of a single ``.yar``/``.yara``
file, an HTTP upload of an archive (``.zip``/``.tar.gz``) of rule files, or the
registration of a path already on the server (a directory or file, indexed in
place so a large rule repo need not travel over HTTP).

Nothing runs automatically: rules are compiled only when the analyst presses
Recompile (the compiled ruleset and a report are cached in the rule store) and
a case is scanned only on demand. Every hit becomes a finding the analyst marks.

Compilation is namespaced per source file, so a broken rule file is reported on
its own without sinking the rest. A file whose rules are all in others already loaded
(a copy, an index of ``include`` lines) is not loaded again. yara-python (Apache-2.0) always runs on the
portable Python under ``tools/`` (where the analysis runs): when this module is
used from another interpreter (the web app), compilation and listing are
delegated to the portable, so rules are validated by the same YARA that scans.
"""

from __future__ import annotations

import io
import json
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any

from .config import settings
from .logging_config import get_logger
from .config import tmo

log = get_logger(__name__)

_RULE_EXT = (".yar", ".yara", ".rule", ".rules")
_MAX_STRINGS = 50          # matched strings kept per rule hit
_MAX_MATCH_DATA = 120      # bytes of matched data kept (hex + printable)
_MAX_INSTANCES = 10        # occurrences kept per matched string
_SCAN_TIMEOUT = tmo(60)         # seconds per file


def _base() -> Path:
    return settings.yara_dir


def rules_dir() -> Path:
    return _base() / "rules"


def _config_path() -> Path:
    return _base() / "config.json"


# id: gmzpt
def _read_config() -> dict[str, Any]:
    try:
        with _config_path().open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            data.setdefault("enabled", [])
            data.setdefault("external_paths", [])
            return data
    except (OSError, json.JSONDecodeError):
        pass
    return {"enabled": [], "external_paths": []}


def _write_config(cfg: dict[str, Any]) -> None:
    _base().mkdir(parents=True, exist_ok=True)
    tmp = _config_path().with_suffix(".tmp")
    tmp.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")
    tmp.replace(_config_path())


def enabled_rules() -> set[str]:
    return set(_read_config().get("enabled", []))


def set_enabled(rule_names: list[str], enabled: bool) -> set[str]:
    cfg = _read_config()
    cur = set(cfg.get("enabled", []))
    if enabled:
        cur.update(rule_names)
    else:
        cur.difference_update(rule_names)
    cfg["enabled"] = sorted(cur)
    _write_config(cfg)
    return cur


# --- adding rules ------------------------------------------------------------

def _safe_name(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]", "_", Path(name).name)[:120] or "rules.yar"


MAX_ARCHIVE_RULES = 512 * 1024 * 1024      # unpacked, of one uploaded archive


def add_upload(filename: str, data: bytes) -> dict[str, Any]:
    """Add rules from an uploaded file: a single rule file or an archive."""
    rules_dir().mkdir(parents=True, exist_ok=True)
    low = filename.lower()
    added: list[str] = []
    room = MAX_ARCHIVE_RULES
    if low.endswith((".zip",)):
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for n in zf.namelist():
                if n.lower().endswith(_RULE_EXT) and not n.endswith("/"):
                    dest = rules_dir() / _safe_name(n)
                    room -= zf.getinfo(n).file_size
                    if room < 0:
                        raise ValueError(f"the rules inside take more than {MAX_ARCHIVE_RULES >> 20} MB")
                    dest.write_bytes(zf.read(n))
                    added.append(dest.name)
    elif low.endswith((".tar.gz", ".tgz", ".tar")):
        mode = "r:gz" if low.endswith((".tar.gz", ".tgz")) else "r:"
        with tarfile.open(fileobj=io.BytesIO(data), mode=mode) as tf:
            for m in tf.getmembers():
                if m.isfile() and m.name.lower().endswith(_RULE_EXT):
                    room -= m.size
                    if room < 0:
                        raise ValueError(f"the rules inside take more than {MAX_ARCHIVE_RULES >> 20} MB")
                    f = tf.extractfile(m)
                    if f:
                        dest = rules_dir() / _safe_name(m.name)
                        dest.write_bytes(f.read())
                        added.append(dest.name)
    else:
        dest = rules_dir() / _safe_name(filename)
        dest.write_bytes(data)
        added.append(dest.name)
    return {"added": added, "count": len(added)}


def register_path(path: str) -> dict[str, Any]:
    """Index a rule file or directory already on the server (referenced in place)."""
    p = Path(path).expanduser()
    if not p.exists():
        raise FileNotFoundError(f"Path does not exist: {path}")
    cfg = _read_config()
    paths = set(cfg.get("external_paths", []))
    paths.add(str(p.resolve()))
    cfg["external_paths"] = sorted(paths)
    _write_config(cfg)
    return {"registered": str(p.resolve()), "rule_files": len(list(_iter_rule_files([str(p.resolve())])))}


def unregister_path(path: str) -> None:
    cfg = _read_config()
    cfg["external_paths"] = [p for p in cfg.get("external_paths", []) if p != path]
    _write_config(cfg)


def remove_source(name: str) -> bool:
    dest = rules_dir() / _safe_name(name)
    if dest.is_file():
        dest.unlink()
        return True
    return False


# gmzpt
def reset(scope: str = "compiled") -> dict[str, Any]:
    """Clear the rule store. ``compiled``: the compiled ruleset and its report (Recompile
    builds them again from the same sources). ``all``: also the uploaded rule files, the
    registered folders / files (only the registration: nothing on disk is touched) and
    the enabled-rule marks — YARA starts empty."""
    removed = []
    for p in (_compiled_path(), _report_path()):
        if p.is_file():
            p.unlink()
            removed.append(p.name)
    if scope == "all":
        import shutil
        if rules_dir().is_dir():
            n = sum(1 for _ in rules_dir().iterdir())
            shutil.rmtree(rules_dir(), ignore_errors=True)
            removed.append(f"{n} uploaded file(s)")
        cfg = _read_config()
        if cfg.get("external_paths") or cfg.get("enabled"):
            removed.append(f"{len(cfg.get('external_paths') or [])} registered path(s), "
                           f"{len(cfg.get('enabled') or [])} enabled rule mark(s)")
        _write_config({"enabled": [], "external_paths": []})
    log.info("YARA rule store reset (%s): %s", scope, ", ".join(removed) or "nothing to clear")
    return {"scope": scope, "removed": removed}


_SET_ASIDE = {"quarantine", "_quarantine"}          # folders of a registered one whose rules somebody put aside


def _iter_rule_files(external_paths: list[str]) -> list[Path]:
    files: list[Path] = []
    if rules_dir().is_dir():
        for p in sorted(rules_dir().iterdir()):
            if p.is_file() and p.suffix.lower() in _RULE_EXT:
                files.append(p)
    for ext in external_paths:
        ep = Path(ext)
        if ep.is_file() and ep.suffix.lower() in _RULE_EXT:
            files.append(ep)
        elif ep.is_dir():
            for p in sorted(ep.rglob("*")):
                # rev: gmzpt
                if p.suffix.lower() in _RULE_EXT and p.is_file() \
                        and not _SET_ASIDE & {x.lower() for x in p.relative_to(ep).parts[:-1]}:
                    files.append(p)
    return files


_COMMENT_LINES = re.compile(r"^[ \t]*(?:/\*.*?\*/[ \t]*$|//[^\n]*$)", re.MULTILINE | re.DOTALL)
_INCLUDE = re.compile(r'^[ \t]*include[ \t]+"([^"\n]+)"[^\n]*$', re.MULTILINE)
_IMPORT = re.compile(r'^[ \t]*import[ \t]+"[^"\n]+"[^\n]*$', re.MULTILINE)
_RULE_HEAD = re.compile(r"^[ \t]*((?:(?:private|global)\s+)*)rule\s+(\w+)", re.MULTILINE)


class _Rules:
    """The rules of each file, read from their text, to tell a file that adds nothing to the ones already loaded.

    Two rules are the same when their name and their text are, apart from line ends, indentation, blank lines and whole
    lines of comment. Anything else, a comment beside a string included, makes them different: when in doubt, load it."""

    def __init__(self) -> None:
        self._own: dict[Path, tuple[frozenset[tuple[str, str]], bool, tuple[Path, ...]]] = {}
        self._loaded: set[tuple[str, str]] = set()
        self._files: list[frozenset[tuple[str, str]]] = []

    def _read(self, path: Path) -> tuple[frozenset[tuple[str, str]], bool, tuple[Path, ...]]:
        """(its own rules, any of them global, the files it includes)"""
        if path not in self._own:
            import hashlib
            text = _COMMENT_LINES.sub("", path.read_text(encoding="utf-8", errors="replace").lstrip("\ufeff"))
            includes = tuple((path.parent / i.replace("\\", "/")).resolve() for i in _INCLUDE.findall(text))
            text = _IMPORT.sub("", _INCLUDE.sub("", text))
            heads = list(_RULE_HEAD.finditer(text))
            rules = set()
            for h, nxt in zip(heads, [*heads[1:], None], strict=False):       # (an index has no rule)
                body = text[h.start():nxt.start() if nxt else len(text)]
                body = "\n".join(line for line in (x.strip() for x in body.splitlines()) if line)
                rules.add((h[2], hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()))
            self._own[path] = (frozenset(rules), any("global" in h[1] for h in heads), includes)
        return self._own[path]

    def of(self, path: Path) -> tuple[frozenset[tuple[str, str]], bool]:
        """(the rules of a file and of those it includes, any of them global)"""
        todo, seen, rules, has_global = [path.resolve()], set(), set(), False
        while todo:
            p = todo.pop()
            if p in seen:
                continue
            seen.add(p)
            own, g, includes = self._read(p)
            rules |= own
            has_global |= g
            todo += includes
        return frozenset(rules), has_global

    def only_includes(self, path: Path) -> bool:
        try:
            own, _g, includes = self._read(path.resolve())
        except OSError:
            return False
        return bool(includes) and not own

    def repeated(self, path: Path) -> bool:
        """Every rule of the file is loaded already. A global rule decides over the others of its file, so a file with
        one is only a repeated one when a single loaded file has them all."""
        try:
            rules, has_global = self.of(path)
        except OSError:
            return False
        if not rules or not rules <= self._loaded:
            return False
        return not has_global or any(rules <= f for f in self._files)

    def add(self, path: Path) -> None:
        try:
            rules, _g = self.of(path)
        except OSError:
            return
        self._loaded |= rules
        self._files.append(rules)


# --- compilation + scanning --------------------------------------------------

def _load_yara() -> tuple[Any, str | None]:
    """Import yara-python. Returns (module, None) or (None, reason).

    The rule store folder is also called ``yara/``; when yara-python is missing,
    ``import yara`` silently resolves to that folder as a namespace package, so
    the module is checked for ``compile`` instead of trusting the import.
    """
    try:
        import yara
    except Exception as exc:  # noqa: BLE001
        return None, f"yara-python not installed: {exc}"
    if not hasattr(yara, "compile"):
        where = ", ".join(str(p) for p in getattr(yara, "__path__", []) or []) or "?"
        return None, ("yara-python not installed in this interpreter "
                      f"('import yara' resolved to the folder {where})")
    return yara, None


def _portable_cmd(op: str) -> list[str] | None:
    """Command to run ``op`` of this module on the portable Python, or None when
    this process already is the portable (or a worker) or there is no portable."""
    import os
    import sys

    if os.environ.get("DOCUTRACEX_YARA_WORKER") == "1":
        return None
    portable = settings.portable_python()
    if not portable:
        return None
    try:
        if portable.resolve() == Path(sys.executable).resolve():
            return None
    except OSError:
        return None
    return [str(portable), "-m", "docutracex.yara_engine", op]


def _run_portable(op: str):
    """Run ``op`` on the portable, yielding each JSON line it prints."""
    import subprocess

    from . import native

    cmd = _portable_cmd(op)
    if cmd is None:
        return
    env = native.subprocess_env()
    env["DOCUTRACEX_YARA_DIR"] = str(settings.yara_dir)  # same rule store as the app
    env["DOCUTRACEX_YARA_WORKER"] = "1"
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                            encoding="utf-8", errors="replace", env=env,
                            cwd=str(Path(__file__).resolve().parent.parent))
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            line = line.strip()
            if line.startswith("{"):
                try:
                    yield json.loads(line)
                except ValueError:
                    continue
    finally:
        try:
            proc.wait(timeout=tmo(600))
        except Exception:  # noqa: BLE001
            proc.kill()
        if proc.returncode:
            err = (proc.stderr.read() if proc.stderr else "").strip()[-300:]
            log.warning("YARA on portable failed (%s): %s", proc.returncode, err)


def _namespace(path: Path) -> str:
    return path.stem


# Compilation happens ONLY when the analyst asks for it (Recompile). The result
# is cached: the compiled ruleset (loaded by scans) and a JSON report (shown by
# the YARA tab without compiling anything).

def _compiled_path() -> Path:
    return _base() / "compiled.yarc"


def _report_path() -> Path:
    return _base() / "compiled.json"


def _sources_snapshot() -> dict[str, Any]:
    """What the ruleset is made of, to tell whether the cache is stale."""
    uploaded = sorted(p.name for p in rules_dir().iterdir()) if rules_dir().is_dir() else []
    return {"external_paths": sorted(_read_config().get("external_paths", [])),
            "uploaded": uploaded}


def _read_report() -> dict[str, Any] | None:
    try:
        data = json.loads(_report_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def compile_stream():
    """Compile the ruleset file by file, yielding progress events, and cache the
    result. Always runs on the portable (delegated when called from the app)."""
    yara, why = _load_yara()
    if _portable_cmd("stream") is not None:
        got = False
        for ev in _run_portable("stream"):
            got = True
            yield ev
        if not got:
            yield {"fatal": f"Could not run YARA on the portable Python. {why or ''}".strip()}
        return
    if yara is None:
        yield {"fatal": why}
        return
    from datetime import datetime, timezone

    cfg = _read_config()
    files = _iter_rule_files(cfg.get("external_paths", []))
    yield {"total": len(files)}
    ok_files: dict[str, str] = {}
    of_file: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    repeated: list[str] = []
    texts = _Rules()
    # the indexes last: what they include is loaded from its own file, which is the one a hit then shows
    for i, f in enumerate(sorted(files, key=texts.only_includes), 1):
        ns = _namespace(f)
        try:
            if texts.repeated(f):
                repeated.append(str(f))
                yield {"i": i, "total": len(files), "file": f.name, "ok": len(ok_files), "errors": len(errors)}
                continue
            one = yara.compile(filepath=str(f))  # validate individually first
            base, k = ns, 1
            while ns in ok_files:
                ns = f"{base}_{k}"; k += 1
            ok_files[ns] = str(f)
            of_file[ns] = [{"name": r.identifier, "namespace": ns, "description": str(
                (r.meta or {}).get("description") or (r.meta or {}).get("desc") or "")} for r in one]
            texts.add(f)
        except Exception as exc:  # noqa: BLE001
            errors.append({"path": str(f), "error": str(exc)})
        yield {"i": i, "total": len(files), "file": f.name,
               "ok": len(ok_files), "errors": len(errors)}
    rules: list[dict[str, Any]] = []
    if not ok_files:
        _compiled_path().unlink(missing_ok=True)
    else:
        try:
            compiled = yara.compile(filepaths=ok_files)
            tmp = _compiled_path().with_suffix(".yarc.tmp")      # swapped in whole: a scan running now keeps a valid file
            compiled.save(str(tmp))
            tmp.replace(_compiled_path())
            rules = [r for ns in ok_files for r in of_file[ns]]
        except Exception as exc:  # noqa: BLE001
            errors.append({"path": "<combined>", "error": str(exc)})
    report = {
        "compiled_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rule_count": len(rules), "file_count": len(files), "errors": errors, "repeated_files": repeated,
        "sources": [{"namespace": ns, "path": p} for ns, p in ok_files.items()],
        "snapshot": _sources_snapshot(), "rules": rules,
    }
    _report_path().write_text(json.dumps(report), encoding="utf-8")
    yield {"done": True, "rule_count": len(rules), "file_count": len(files), "errors": errors, "repeated": len(repeated)}


def recompile_in_background() -> None:
    """Recompile every rule of the configured paths (and the uploaded ones) in a daemon thread. Called at
    startup so rules edited on disk since the last run are always in force."""
    import logging
    import threading
    log = logging.getLogger(__name__)

    def run() -> None:
        try:
            done: dict[str, Any] = {}
            for ev in compile_stream():
                if ev.get("fatal"):
                    log.warning("YARA rules not recompiled at startup: %s", ev["fatal"])
                    return
                if ev.get("done"):
                    done = ev
            if done:
                log.info("YARA rules recompiled at startup: %d rule(s) from %d file(s), %d error(s)",
                         done["rule_count"], done["file_count"], len(done["errors"]))
        except Exception:
            log.exception("YARA rules not recompiled at startup")
    threading.Thread(target=run, name="yara-recompile", daemon=True).start()


def list_rules() -> dict[str, Any]:
    """The last compilation (from cache; nothing is compiled here)."""
    report = _read_report()
    if report is None:
        snap = _sources_snapshot()
        return {"compiled": False, "rule_count": 0, "file_count": 0, "errors": [], "rules": [],
                "stale": bool(snap["external_paths"] or snap["uploaded"]), "sources_config": snap}
    snap = _sources_snapshot()
    stale = report.get("snapshot") != snap
    report = {k: v for k, v in report.items() if k != "snapshot"}
    return {**report, "compiled": True, "stale": stale, "sources_config": snap}


def rule_files(report: dict[str, Any]) -> dict[str, str]:
    """namespace → the file it was loaded from"""
    return {s["namespace"]: s["path"] for s in report.get("sources") or [] if s.get("namespace")}


def same_name(report: dict[str, Any]) -> list[dict[str, Any]]:
    """The rule names loaded from more than one file, with those files; the most repeated first. After leaving out the
    repeated files these are rules that share their name with a different text, or copies in files that have others too."""
    files, by_name = rule_files(report), {}
    for r in report.get("rules") or []:
        by_name.setdefault(r["name"], []).append(files.get(r.get("namespace") or "", ""))
    return sorted(({"name": n, "files": f} for n, f in by_name.items() if len(f) > 1), key=lambda x: (-len(x["files"]), x["name"]))


def compile_rules() -> tuple[Any, dict[str, Any]]:
    """Load the compiled ruleset for scanning. Returns (compiled_or_None, report).

    Never compiles: it uses what the last Recompile produced."""
    yara, why = _load_yara()
    if yara is None:
        return None, {"available": False, "error": why, "rule_count": 0, "errors": []}
    report = _read_report()
    if report is None or not _compiled_path().is_file():
        return None, {"available": True, "rule_count": 0, "errors": [],
                      "error": "Rules not compiled yet: compile them in Settings → YARA rules."}
    try:
        compiled = yara.load(str(_compiled_path()))
    except Exception as exc:  # noqa: BLE001
        return None, {"available": True, "rule_count": 0, "errors": [],
                      "error": f"Compiled rules could not be loaded ({exc}); recompile them."}
    meta = {k: v for k, v in report.items() if k not in ("rules", "snapshot", "repeated_files")}
    return compiled, {"available": True, **meta}


def _rule_end(text: str, start: int) -> int:
    """Index just past the closing brace of the rule body starting at ``start``
    (the first ``{``), skipping strings, regexes and comments."""
    depth, i, n = 0, start, len(text)
    prev = ""  # last significant char, to tell a /regex/ from a division
    while i < n:
        c = text[i]
        if text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j == -1 else j
            continue
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        if c == '"' or (c == "/" and (prev == "=" or text[max(0, i - 12):i].rstrip().endswith("matches"))):
            i += 1
            while i < n and text[i] != c:
                i += 2 if text[i] == "\\" else 1
            i += 1
            prev = c
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return i + 1
        if not c.isspace():
            prev = c
        i += 1
    return n


def rule_source(path: str | Path, name: str) -> str:
    """Return the source text of rule ``name`` in the file at ``path`` ("" if not found)."""
    try:
        # tag: gmzpt
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    m = re.search(r"^[ \t]*(?:(?:private|global)\s+)*rule\s+" + re.escape(name) + r"\b",
                  text, re.MULTILINE)
    if not m:
        return ""
    brace = text.find("{", m.end())
    if brace == -1:
        return ""
    return text[m.start():_rule_end(text, brace)].strip()


def _printable(data: bytes) -> str:
    """Readable form of matched bytes: UTF-16LE text when it looks like it,
    else ASCII with non-printable bytes as dots."""
    if len(data) >= 4 and data[1::2].count(0) >= len(data) // 2 - 1:
        try:
            txt = data.decode("utf-16-le", "replace")
            if all(ch.isprintable() or ch in "\r\n\t" for ch in txt):
                return txt
        except Exception:  # noqa: BLE001
            pass
    return "".join(chr(b) if 32 <= b < 127 else "." for b in data)


def _match_to_dict(m: Any, enabled: set[str]) -> dict[str, Any]:
    strings = []
    try:
        for s in (m.strings or [])[:_MAX_STRINGS]:
            insts = getattr(s, "instances", None)
            if insts is not None:  # yara-python >= 4.3
                for inst in insts[:_MAX_INSTANCES]:
                    data = bytes(inst.matched_data)
                    strings.append({"id": getattr(s, "identifier", ""),
                                    "offset": inst.offset,
                                    "length": getattr(inst, "matched_length", len(data)),
                                    "data": data[:_MAX_MATCH_DATA].hex(),
                                    "text": _printable(data[:_MAX_MATCH_DATA])})
            else:  # older tuple form (offset, identifier, data)
                off, ident, data = s
                data = bytes(data)
                strings.append({"id": ident, "offset": off, "length": len(data),
                                "data": data[:_MAX_MATCH_DATA].hex(),
                                "text": _printable(data[:_MAX_MATCH_DATA])})
    except Exception:  # noqa: BLE001
        pass
    return {
        "rule": m.rule,
        "namespace": getattr(m, "namespace", ""),
        "tags": list(getattr(m, "tags", []) or []),
        "meta": dict(getattr(m, "meta", {}) or {}),
        "strings": strings,
        "enabled": m.rule in enabled,
    }


_CTX_LINES = 6             # hexdump lines (16 bytes) of context before/after a match (96 bytes)
_CTX_MAX_LINES = 16        # cap for long matches


def _add_context(path: Path, matches: list[dict[str, Any]]) -> None:
    """Attach to each matched string the surrounding bytes, aligned to 16-byte
    lines (a few lines before and after), so the analyst sees the match in
    context. Read straight from the scanned file."""
    try:
        size = path.stat().st_size
        with path.open("rb") as fh:
            for m in matches:
                for st in m.get("strings", []):
                    off, ln = int(st.get("offset", 0)), max(1, int(st.get("length", 1)))
                    start = max(0, (off // 16 - _CTX_LINES) * 16)
                    end = min(size, ((off + ln + 15) // 16 + _CTX_LINES) * 16,
                              start + _CTX_MAX_LINES * 16 + 2 * _CTX_LINES * 16)
                    fh.seek(start)
                    st["context"] = {"start": start, "data": fh.read(end - start).hex()}
    except OSError as exc:
        log.warning("Could not read YARA match context from %s: %s", path, exc)


def scan_path(compiled: Any, path: Path, enabled: set[str]) -> list[dict[str, Any]]:
    if compiled is None:
        return []
    try:
        matches = compiled.match(filepath=str(path), timeout=_SCAN_TIMEOUT)
    except Exception as exc:  # noqa: BLE001
        log.warning("YARA scan failed on %s: %s", path, exc)
        return []
    out = [_match_to_dict(m, enabled) for m in matches]
    _add_context(path, out)
    return out


def _main(argv: list[str]) -> int:
    """Worker entry point run on the portable: ``-m docutracex.yara_engine stream``
    prints the compile_stream events, one JSON line each."""
    for ev in compile_stream():
        print(json.dumps(ev, default=str), flush=True)
    return 0


if __name__ == "__main__":
    import sys

    raise SystemExit(_main(sys.argv[1:]))
