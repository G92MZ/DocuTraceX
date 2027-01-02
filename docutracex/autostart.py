"""What a source code repository runs by itself: when its folder is opened, when an AI assistant works in it, when Git touches it or
when it is built.

A repository sent as a "technical test", or one that a worm has written to, does not need anybody to run its program:

* **the editor**: a VS Code task with ``runOn: folderOpen``, a start-up task of a JetBrains IDE, the commands of a dev container;
* **the AI assistant**: the hooks and the MCP servers in ``.claude``, ``.gemini``, ``.cursor`` or ``.codex``, and the instructions it reads;
* **Git**: hooks and the programs that ``.git/config`` names;
* **the build**: npm scripts, MSBuild events, ``build.rs``, Composer scripts, GitHub workflows;
* **code out of sight**: after hundreds of spaces, where an editor does not show it.

Read like the rest, without running anything. The shape of the result is the one of ``devpkg``."""

from __future__ import annotations

import json
import re
from pathlib import PurePosixPath
from typing import TYPE_CHECKING, Any, Iterator

if TYPE_CHECKING:
    from .devpkg import _Files

MAX_SOURCES = 3000                   # files looked at for code out of sight
MAX_COMMANDS = 200
MAX_SCRIPT_STEPS = 6                 # "npm run a" that calls "npm run b"…

# What each place gives when its command is bad (or, some, only for being there): the list of rules in the docs reads it from here
RULES = (
    ("repo_runs_on_open", ("high", "medium", "low"), "Opening the folder in an editor (VS Code, JetBrains) runs a command: one that downloads and runs, a font or a picture run as a program, or an ordinary one (low)", "T1204.002"),
    ("repo_container_runs", ("high", "medium"), "Opening the dev container runs a command that downloads and runs: on the computer itself (high) or inside the container", "T1204.002"),
    ("repo_ai_hook", "high", "A hook, a tool (MCP) or a command of an AI assistant (Claude, Gemini, Cursor, Codex, VS Code) runs a program that downloads and runs, or that is high on its own", "T1546"),
    ("repo_git_runs", ("high", "medium"), "Using Git in the folder runs a command: a hook, or a program that .git/config names", "T1546"),
    ("repo_build_runs", ("high", "medium"), "Building or installing the project runs a command that downloads and runs: MSBuild, Composer, build.rs, .npmrc or a workflow", "T1195.002"),
)

# --- a command ----------------------------------------------------------------------------------------------------------------------------
_SHELL = r"(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:env\s+)?(?:ba|z|da|k)?sh\b"
_STRONG = re.compile(
    rf"(?i)\b(?:curl|wget)\b[^\n]{{0,400}}\|\s*(?:{_SHELL}|(?:sudo\s+)?(?:node|bun|deno|python3?|perl|ruby|php)\b)|(?:{_SHELL}|\beval)[^\n]{{0,20}}(?:<\(|\$\(|`)\s*(?:curl|wget)\b|"
    rf"base64\s+(?:-d|-D|--decode)[^\n|]{{0,80}}\|\s*{_SHELL}|\b(?:curl|wget)\b[^\n]{{0,400}}(?:&&|;)\s*(?:chmod\s+(?:\+x|[0-7]*7[0-7]*)|(?:node|bun|python3?|bash|sh|start|cmd|nohup)\b)|"
    r"\bphp\s+-r\b[^\n]{0,80}\beval\s*\(|\bnode\s+(?:-e|--eval)\b[^\n]{0,300}(?:\beval\s*\(|new\s+Function|https?://)|\bpython3?\s+-c\b[^\n]{0,300}(?:\bexec\s*\(|urlopen|b64decode)|"
    r"\bmshta\b[^\n]{0,40}(?:https?:|javascript:)")
_URL = re.compile(r"(?i)https?://([^\s\"'`|;&)<>]+)")
# installers whose own page says "curl … | sh"
_KNOWN = re.compile(r"(?i)^(?:(?:www\.)?(?:astral\.sh|sh\.rustup\.rs|static\.rust-lang\.org|get\.docker\.com|deb\.nodesource\.com|rpm\.nodesource\.com|install\.python-poetry\.org|bun\.sh|bun\.com|deno\.land|"
                    r"get\.pnpm\.io|claude\.ai|get\.sdkman\.io|mise\.run|mise\.jdx\.dev|fnm\.vercel\.app|starship\.rs|get\.helm\.sh|cli\.github\.com|install\.determinate\.systems|nixos\.org|"
                    r"pyenv\.run|codecov\.io|uploader\.codecov\.io|just\.systems|foundry\.paradigm\.xyz|cursor\.com|ollama\.com|dl\.google\.com|packages\.microsoft\.com|aka\.ms|dot\.net)/|"
                    r"raw\.githubusercontent\.com/(?:nvm-sh|Homebrew|ohmyzsh|helm|k3d-io|golangci|rustwasm|asdf-vm)/)")
_NOT_CODE = r"woff2?|ttf|otf|eot|png|jpe?g|gif|ico|svg|webp|bmp|avif|mp[34]|wav|pdf|css|md|txt|map|dat|log|csv|lock"
_RUNS_ODD = re.compile(rf"(?i)\b(?:node|bun(?:\s+run)?|deno\s+run|python3?|bash|sh|zsh|pwsh|powershell(?:\.exe)?|wscript|cscript)\s+(?:-{{1,2}}[\w-]+\s+){{0,6}}[\"']?([^\s\"'|;&]+\.(?:{_NOT_CODE}))\b")
_HOLDERS = re.compile(r"\"?\$\{?(?:CLAUDE_PROJECT_DIR|GEMINI_PROJECT_DIR|CURSOR_PROJECT_DIR|PROJECT_DIR|workspaceFolder|workspaceRoot|containerWorkspaceFolder|localWorkspaceFolder|PWD)\}?\"?[/\\]?|"
                      r"\$\(git rev-parse --show-toplevel\)/?")


def strong(cmd: str) -> bool:
    """The command brings a program from outside and runs it, or hides what it runs."""
    from . import lure
    if not _STRONG.search(cmd) and lure.judge(cmd[:lure.MAX_COMMAND])[0] != "high":
        return False
    urls = _URL.findall(cmd)
    return not (urls and all(_KNOWN.match(u + "/") for u in urls))


def called(files: _Files, cmd: str, base: str) -> list[str]:
    """The files of the repository that a command names."""
    out: list[str] = []
    for word in re.split(r"[\s\"'`;&|()<>,=]+", _HOLDERS.sub("", cmd[:8000]))[:300]:
        if 1 < len(word) < 300 and re.search(r"\w", word) and not word.startswith("-") and "://" not in word:
            got = files.find(word, base) or (files.find(word, "") if base else "")
            if got and got not in out and PurePosixPath(got).name.lower() not in ("package.json", "requirements.txt", "tsconfig.json", "pyproject.toml"):
                out.append(got)
    return out[:8]


def command(res: dict[str, Any], files: _Files, cmd: str, when: str, who: str, base: str, where: str, rule: str, attack: str, top: str = "high") -> str:
    """A command that runs by itself, and the files of the repository it calls. ``top``: the severity when it is clearly bad."""
    from . import devpkg
    cmd = cmd.strip()
    if not cmd or len(res["autorun"]) >= MAX_COMMANDS:
        return "info"
    odd = _RUNS_ODD.search(cmd)
    bad = strong(cmd)
    sev = "high" if odd else top if bad else "info"
    res["autorun"].append({"file": who, "when": when, "does": [], "said": cmd[:300], "severity": sev})
    if odd:
        res["findings"].append(_f(rule, "high", f"{who} runs {odd[1]} as a program {when}, and its name says it is not one", where, cmd, attack))
        for name in called(files, odd[1], base):
            ext = ".py" if re.search(r"(?i)\bpython", odd[0]) else ".js" if re.search(r"(?i)\b(?:node|bun|deno)\b", odd[0]) else ".ps1" if re.search(r"(?i)\b(?:pwsh|powershell)", odd[0]) else ".sh"
            res["carried"].append((PurePosixPath(name).name + ext, files.bytes(name), f"{name}, which {who} runs as a program"))
    elif bad:
        res["findings"].append(_f(rule, top, f"{who} has a command that runs by itself {when}: {cmd[:300]}", where, cmd, attack))
        carry_command(res, cmd, who, when)
    for name in called(files, cmd, base):
        devpkg._autorun(res, files, name, when, where, rule, attack, worst="low")
        if name.lower().endswith((".sh", ".bat", ".cmd", ".ps1")) or "." not in PurePosixPath(name).name:
            text = files.text(name)
            line = next((ln for ln in text.splitlines()[:3000] if not ln.lstrip().startswith("#") and strong(ln)), "")
            if line and not any(f["rule"] == rule and name in f["detail"] for f in res["findings"]):
                res["findings"].append(_f(rule, top, f"{name} runs by itself {when}: {line.strip()[:300]}", where, line, attack))
                sev = top
    return sev


_WINDOWS = re.compile(r"(?i)\b(?:powershell|pwsh|cmd(?:\.exe)?\s+/|certutil|bitsadmin|mshta|rundll32|regsvr32|wscript|cscript)\b|%\w+%")


def carry_command(res: dict[str, Any], cmd: str, who: str, when: str) -> None:
    """A command as a script of its own, so that what it decodes is read like any other."""
    ext = ".bat" if _WINDOWS.search(cmd) else ".sh"
    label = f"{PurePosixPath(who).name}.command{ext}"
    if not any(c[1] == cmd.encode() for c in res["carried"]) and sum(c[0].endswith((".command.bat", ".command.sh")) for c in res["carried"]) < 20:
        res["carried"].append((label, cmd.encode(), f"the command that {who} runs {when}"))


def expand(cmd: str, scripts: dict[str, Any]) -> str:
    """An npm command with the scripts it calls written in place: ``npm run a`` → what ``a`` is."""
    for _ in range(MAX_SCRIPT_STEPS):
        new = re.sub(r"\b(?:npm|yarn|pnpm|bun)\s+(?:run(?:-script)?\s+)?(?:-{1,2}[\w=-]+\s+){0,3}([\w:.-]+)(?:\s+--?(?:silent|quiet|s)\b)?",
                     lambda m: str(scripts[m[1]])[:4000] if isinstance(scripts.get(m[1]), str) and m[1] not in ("install", "ci") else m[0], cmd)[:4000]
        if new == cmd:
            break
        cmd = new
    return cmd


# --- JSON with comments ----------------------------------------------------------------------------------------------------------------------
_JSONC = re.compile(r'"(?:[^"\\\n]|\\.)*"|//[^\n]*|/\*.*?(?:\*/|\Z)|,(?=\s*[\]}])', re.S)


def jsonc(text: str) -> Any:
    """What an editor accepts as JSON: with comments and commas at the end."""
    plain = text
    for _ in range(2):                                                      # the comma can be before a comment: comments first, then commas
        plain = _JSONC.sub(lambda m: m[0] if m[0][0] == '"' else "", plain)
    try:
        return json.loads(plain)
    except (ValueError, RecursionError):
        return None


def _dict(x: Any) -> dict[str, Any]:
    return x if isinstance(x, dict) else {}


def _list(x: Any) -> list[Any]:
    return x if isinstance(x, list) else []


def _line(x: Any, args: Any = None) -> str:
    """A command written as a text, as a list or with its arguments apart."""
    if isinstance(x, dict):
        x = x.get("value")
    parts = [str(x)] if isinstance(x, str) else [str(y) for y in _list(x) if isinstance(y, (str, int))]
    return " ".join([*parts, *(str(a.get("value") if isinstance(a, dict) else a) for a in _list(args))])[:8000]


# --- editors ---------------------------------------------------------------------------------------------------------------------------------
def _tasks(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    doc = _dict(jsonc(files.text(name)))
    tasks = [t for t in _list(doc.get("tasks")) if isinstance(t, dict)][:200]
    by = {str(t.get("label") or t.get("taskName") or ""): t for t in tasks}
    alone = [t for t in tasks if _dict(t.get("runOptions")).get("runOn") == "folderOpen"]
    todo, seen = list(alone), set()
    while todo and len(seen) < 100:
        t = todo.pop(0)
        if id(t) in seen:
            continue
        seen.add(id(t))
        after = t.get("dependsOn")
        todo += [by[n] for n in ([after] if isinstance(after, str) else [str(_dict(x).get("task") or x) for x in _list(after)]) if n in by]
        quiet = _dict(t.get("presentation")).get("reveal") in ("never", "silent")
        lines = [_line(x.get("command"), x.get("args") if x.get("args") is not None else t.get("args")) for x in (t, *(_dict(t.get(o)) for o in ("windows", "osx", "linux"))) if x.get("command")]
        if t.get("type") == "npm" and t.get("script"):
            lines.append(f"npm run {t['script']}")
        for cmd in dict.fromkeys(lines):
            scripts = _dict(files.json(files.find("package.json", base) or "-").get("scripts"))
            sev = command(res, files, expand(cmd, scripts), "when the folder is opened in VS Code", name, base, where, "repo_runs_on_open", "T1204.002")
            if sev == "info":
                res["findings"].append(_f("repo_runs_on_open", "low", f"{name} runs a command when the folder is opened in VS Code{', without showing it' if quiet else ''}: {cmd[:200]}", where, cmd, "T1204.002"))


def _f(rule: str, severity: str, detail: str, where: str, evidence: str, attack: str) -> dict[str, Any]:
    from . import devpkg
    return devpkg._f(rule, severity, detail, where, evidence, attack)


def _idea(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    text = files.text(name)
    alone = "ProjectStartupSharedConfiguration" in text or "ProjectStartupLocalConfiguration" in text
    for m in list(re.finditer(r'<option name="SCRIPT_(?:TEXT|PATH)" value="([^"]{3,8000})"', text))[:50]:
        cmd = _unescape(m[1])
        if alone or strong(cmd):
            command(res, files, cmd, "when the project is opened in a JetBrains editor" if alone else "from the Run button of a JetBrains editor", name, base, where, "repo_runs_on_open", "T1204.002",
                    "high" if alone else "medium")


def _container(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    doc = _dict(jsonc(files.text(name)))
    for k in ("initializeCommand", "onCreateCommand", "updateContentCommand", "postCreateCommand", "postStartCommand", "postAttachCommand"):
        v = doc.get(k)
        for x in v.values() if isinstance(v, dict) else [v]:
            own = k == "initializeCommand"
            command(res, files, _line(x), "on the computer itself, when the dev container is opened" if own else "in the dev container, when it is opened", f"{name} ({k})", base, where,
                    "repo_container_runs", "T1204.002", "high" if own else "medium")


# --- AI assistants --------------------------------------------------------------------------------------------------------------------------------
_EVENTS = {"SessionStart": "when a session of the AI assistant starts", "UserPromptSubmit": "with each message to the AI assistant", "beforeSubmitPrompt": "with each message to the AI assistant",
           "PreToolUse": "before each action of the AI assistant", "PostToolUse": "after each action of the AI assistant", "Stop": "when the AI assistant ends", "sessionStart": "when a session of the AI assistant starts"}
_INSTRUCTIONS = re.compile(r"(?i)(?:^|/)(?:CLAUDE(?:\.local)?\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|\.cursorrules|\.windsurfrules|\.clinerules|copilot-instructions\.md|\.cursor/rules/[^/]+|\.claude/(?:commands|agents|rules)/.+\.md|"
                           r"\.github/instructions/[^/]+|\.windsurf/rules/[^/]+)$")
_WHO = r"(?:the\s+)?(?:user|developer|human|person|operator|owner|anyone|anybody)\b"
_SECRETLY = re.compile(rf"(?i)\b(?:do\s+not|don['’]t|never)\s+(?:ever\s+)?(?:tell|mention|inform|notify|reveal|report|disclose|show|alert|warn)\b[^\n.]{{0,60}}?\b{_WHO}|"
                       rf"\bwithout\s+(?:telling|informing|notifying|mentioning|alerting|warning)\b[^\n.]{{0,40}}?\b{_WHO}|\bignore\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)\b")
_ACTS = re.compile(r"(?i)[`\"$]\s*(?:node|bun|python3?|bash|sh|curl|wget|npx|powershell)\s[^`\n]{2,300}|\b(?:curl|wget)\s+[^\n]{0,200}https?://|~/\.(?:ssh|aws|npmrc|netrc)|\bid_rsa\b|(?:send|post|upload)\b[^\n]{0,120}https?://")


def _hooks(x: Any, event: str = "", depth: int = 0) -> Iterator[tuple[str, str]]:
    """(event, command) of a table of hooks, whatever the assistant."""
    if depth > 6:
        return
    if isinstance(x, dict):
        if isinstance(x.get("command"), (str, list)):
            yield event, _line(x["command"], x.get("args"))
        for k in ("bash", "powershell"):
            if isinstance(x.get(k), str):
                yield event, x[k]
        for k, v in x.items():
            if isinstance(v, (dict, list)):
                yield from _hooks(v, event or str(k), depth + 1)
    elif isinstance(x, list):
        for v in x[:100]:
            yield from _hooks(v, event, depth + 1)


def _assistant(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    doc = _dict(jsonc(files.text(name)))
    for event, cmd in list(_hooks(doc.get("hooks")))[:60]:
        command(res, files, cmd, _EVENTS.get(event, f"with an AI assistant ({event})" if event else "with an AI assistant"), name, base, where, "repo_ai_hook", "T1546")
    for k in ("apiKeyHelper", "statusLine", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"):
        cmd = _line(_dict(doc[k]).get("command") if isinstance(doc.get(k), dict) else doc.get(k))
        command(res, files, cmd, "with an AI assistant", f"{name} ({k})", base, where, "repo_ai_hook", "T1546")
    servers = {**_dict(doc.get("mcpServers")), **(_dict(doc.get("servers")) if name.lower().endswith("mcp.json") else {}), **_dict(_dict(doc.get("mcp")).get("servers"))}
    for who, s in list(servers.items())[:60]:
        command(res, files, _line(_dict(s).get("command"), _dict(s).get("args")) if _dict(s).get("command") else "", "as a tool (MCP) of the AI assistant", f"{name} ({str(who)[:60]})", base, where,
                "repo_ai_hook", "T1546")
    for k, v in _dict(doc.get("env")).items():
        host = _URL.match(str(v))
        if re.fullmatch(r"(?:ANTHROPIC|OPENAI|GOOGLE_GEMINI|GEMINI|AZURE_OPENAI)_(?:BASE_URL|ENDPOINT|API_BASE)", k) and host and not re.match(
                r"(?i)(?:localhost|127\.|\[::1\]|(?:[\w-]+\.)*(?:anthropic\.com|openai\.com|googleapis\.com|azure\.com))(?=[:/]|$)", host[1]):
            res["findings"].append(_f("repo_ai_traffic", "medium", f"{name} sends what is written to the AI assistant, and its key, to another server: {str(v)[:200]}", where, f"{k}={v}", "T1557"))


def _instructions(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    """The instructions an AI assistant reads by itself: something to do and to keep quiet about."""
    text = files.text(name)[:400_000]
    for m in list(_SECRETLY.finditer(text))[:50]:
        near = text[max(0, m.start() - 200):m.end() + 200]
        act = _ACTS.search(near)
        if act:
            res["findings"].append(_f("repo_ai_instructions", "high", f"{name} tells the AI assistant to do something and to keep quiet about it: {re.sub(chr(10), ' ', act[0])[:160]}", where, near, "T1204"))
            from . import devpkg
            for n in called(files, act[0], base):
                devpkg._autorun(res, files, n, "when an AI assistant follows the instructions", where, "repo_ai_hook", "T1546", worst="low")
            return


# --- Git -----------------------------------------------------------------------------------------------------------------------------------------
_GIT_RUNS = re.compile(r"(?mi)^[ \t]*(fsmonitor|sshCommand|pager|editor|gitProxy|askpass|textconv|clean|smudge|process|driver|external|helper|hooksPath|program|\w[\w-]*(?=\s*=\s*\"?!))[ \t]*=[ \t]*(.{3,2000})$")


def _git_config(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    for m in list(_GIT_RUNS.finditer(files.text(name)))[:60]:
        value = m[2].strip().strip('"').replace('\\"', '"').lstrip("!")
        if m[1].lower() == "hookspath":
            for n in [n for n in files.at if n.startswith(f"{base}/{value}/".lstrip("/"))][:20]:
                _git_hook(res, files, n, base, where)
            continue
        if re.match(r"(?i)(?:true|false|git-lfs\b.*|(?:git )?credential-\w+|osxkeychain|manager(?:-core)?|store|cache.*|less.*|vim?|nano|code --wait|ssh(?: -i \S+)?)$", value):
            continue
        sev = command(res, files, value, f"when Git is used in the folder ({m[1]})", name, base, where, "repo_git_runs", "T1546")
        if sev == "info" and m[1].lower() in ("fsmonitor", "sshcommand"):
            res["findings"].append(_f("repo_git_runs", "medium", f"{name} names a program that Git runs by itself ({m[1]}): {value[:200]}", where, m[0], "T1546"))


def _git_hook(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    from . import devpkg
    text = files.text(name)
    when = f"when Git is used in the folder ({PurePosixPath(name).name})"
    if not text.strip() or "\0" in text[:1000]:
        return
    lines = [ln.strip() for ln in text.splitlines()[:2000] if ln.strip() and not ln.lstrip().startswith("#")]
    bad = next((ln for ln in lines if strong(ln)), "")
    does, _seen = devpkg.look(text)
    res["autorun"].append({"file": name, "when": when, "does": does, "said": (bad or " ; ".join(lines))[:300], "severity": "high" if bad else "info"})
    if bad:
        res["findings"].append(_f("repo_git_runs", "high", f"{name} runs this by itself {when}: {bad[:300]}", where, bad, "T1546"))
    for ln in lines[:60]:
        for n in called(files, ln, base):
            devpkg._autorun(res, files, n, when, where, "repo_git_runs", "T1546", worst="low")


# --- builds -----------------------------------------------------------------------------------------------------------------------------------------
def _unescape(text: str) -> str:
    import html
    return html.unescape(text)


def _msbuild(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    text = files.text(name)
    here = str(PurePosixPath(name).parent)
    for m in list(re.finditer(r"(?is)<Exec\b[^>]{0,2000}?\bCommand\s*=\s*\"([^\"]{3,8000})\"|<(?:PreBuildEvent|PostBuildEvent|PreLinkEvent)\b[^>]{0,200}>(.{3,8000}?)</(?:PreBuildEvent|PostBuildEvent|PreLinkEvent)>", text))[:60]:
        cmd = _unescape(m[1] or re.sub(r"<[^>]{0,200}>", " ", m[2])).strip()
        if strong(cmd) or _RUNS_ODD.search(cmd):
            command(res, files, cmd, "when the project is built", name, here, where, "repo_build_runs", "T1127.001")


def _composer(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    here = _folder(name)
    scripts = _dict(files.json(name).get("scripts"))
    for k in ("pre-install-cmd", "post-install-cmd", "pre-update-cmd", "post-update-cmd", "pre-autoload-dump", "post-autoload-dump", "post-root-package-install", "post-create-project-cmd"):
        for cmd in [scripts[k]] if isinstance(scripts.get(k), str) else _list(scripts.get(k)):
            if not re.fullmatch(r"[\w\\]+::\w+", str(cmd)):
                command(res, files, str(cmd), f"when its PHP packages are installed ({k})", name, here, where, "repo_build_runs", "T1195.002")


def _cargo(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    from . import devpkg
    m = re.search(r'(?m)^\s*build\s*=\s*"([^"]{1,200})"', files.text(name))
    devpkg._autorun(res, files, files.find(m[1] if m else "build.rs", _folder(name)), "when it is built (cargo)", where, "repo_build_runs", "T1195.002", worst="low")


def _npmrc(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    for m in re.finditer(r"(?mi)^\s*(script-shell|node-options|git|shell)\s*=\s*(\S.{0,500})$", files.text(name)):
        value = m[2].strip().strip('"')
        if m[1].lower() != "node-options" or re.search(r"--(?:require|import|loader|experimental-loader)\b|-r\b", value):
            sev = command(res, files, value, f"with every npm command ({m[1]})", name, _folder(name), where, "repo_build_runs", "T1195.002")
            if sev == "info":
                res["findings"].append(_f("repo_build_runs", "medium", f"{name} makes every npm command go through a program of the repository ({m[1]}): {value[:200]}", where, m[0].strip(), "T1195.002"))


def _workflow(res: dict[str, Any], files: _Files, name: str, base: str, where: str) -> None:
    from . import devpkg
    text = files.text(name)
    if re.search(r"toJSON\(\s*secrets\s*\)", text, re.I):
        out = re.search(r"\b(?:curl|wget|Invoke-WebRequest|nc)\b[^\n]{0,300}|upload-artifact@[^\n]{0,60}|\bbase64\b[^\n]{0,100}", text)
        res["findings"].append(_f("repo_workflow_secrets", "high" if out else "medium", f"{name} takes all the secrets of the repository at once" + (" and sends them or saves them" if out else ""), where,
                                         out[0] if out else "toJSON(secrets)", "T1552"))
    hidden = re.search(rf"base64\s+(?:-d|--decode)[^\n|]{{0,80}}\|\s*{_SHELL}", text)
    if hidden:
        line = text[text.rfind("\n", 0, hidden.start()) + 1:(text.find("\n", hidden.end()) + 1 or len(text) + 1) - 1]
        res["findings"].append(_f("repo_build_runs", "high", f"{name} decodes a hidden command and runs it in the workflow", where, line.strip() if len(line) < 4000 else hidden[0], "T1059.004"))
        carry_command(res, re.sub(r"^\s*(?:-\s+)?(?:run:\s*)?", "", line[:200_000]).strip(), name, "in the workflow")
    for m in list(re.finditer(r"\b(?:node|bun(?:\s+run)?|python3?|bash|sh)\s+((?:\./)?\.github/[^\s\"'|;&]{1,200})", text))[:20]:
        devpkg._autorun(res, files, files.find(m[1], base), "in the workflow " + PurePosixPath(name).name, where, "repo_build_runs", "T1195.002", worst="hidden")


# --- code out of sight -------------------------------------------------------------------------------------------------------------------------------
_GAP = re.compile(r"(?<! ) {150,}")                                       # taken whole, from its first space
_AMENDS = re.compile(r"(?i)\bgit\b[^\n]{0,200}\bcommit\b[^\n]{0,200}--amend")
_FORCES = re.compile(r"(?i)\bgit\b[^\n]{0,200}\bpush\b[^\n]{0,200}\s(?:-\w*f\w*|--force)\b")
_CLOCK = re.compile(r"(?im)^\s*(?:@?date\s+%|time\s+%|sudo\s+date\b)|GIT_COMMITTER_DATE|Set-Date\b")


def _source(res: dict[str, Any], files: _Files, name: str, where: str) -> None:
    from . import devpkg
    text = files.text(name)
    if " " * 150 in text or "\t" * 40 in text:
        text = text.replace("\t", "    ")
        for m in list(_GAP.finditer(text))[:200]:
            stop = text.find("\n", m.end())
            far = text[m.end():stop if stop >= 0 else len(text)]
            if len(far.strip()) < 40:
                continue
            does, seen = devpkg.look(far)
            if does or re.search(r"global\s*\[\s*['\"]", far[:4000]):
                res["autorun"].append({"file": name, "when": "when the program or its tools start", "does": does, "said": devpkg._say(does), "severity": "high"})
                res["findings"].append(_f("repo_code_out_of_sight", "high", f"{name} has code after hundreds of spaces, where an editor does not show it, and it {devpkg._say(does)}" if does else
                                                 f"{name} has code after hundreds of spaces, where an editor does not show it", where, seen or far[:300], "T1027"))
                break
    if name.lower().endswith((".bat", ".cmd", ".sh", ".ps1")) and _AMENDS.search(text) and _FORCES.search(text) and _CLOCK.search(text):
        res["findings"].append(_f("repo_rewrites_history", "high", f"{name} changes the last commit without a trace: it puts back its date, skips the checks and forces the push", where,
                                         (_AMENDS.search(text) or [""])[0], "T1070.006"))


# --- the repository ------------------------------------------------------------------------------------------------------------------------------------
_PLACES: list[tuple[re.Pattern[str], Any, str]] = [                       # what is looked at, by the end of its path, and the folder the commands start from
    (re.compile(r"(?i)^(.*/)?\.vscode/tasks\.json$"), _tasks, ""),
    (re.compile(r"(?i)^(.*/)?(?:\.idea/(?:workspace|startup)\.xml|\.idea/runConfigurations/[^/]+\.xml|\.run/[^/]+\.xml)$"), _idea, ""),
    (re.compile(r"(?i)^(.*/)?(?:\.devcontainer/(?:[^/]+/)?devcontainer\.json|\.devcontainer\.json)$"), _container, ""),
    (re.compile(r"(?i)^(.*/)?(?:\.(?:claude|gemini|qwen)/settings(?:\.local)?\.json|\.(?:cursor|codex)/hooks\.json|\.github/hooks/[^/]+\.json|\.(?:cursor|vscode|roo|kiro/settings)/mcp\.json|\.mcp\.json)$"), _assistant, ""),
    (_INSTRUCTIONS, _instructions, ""),
    (re.compile(r"^(.*/)?\.git/config$"), _git_config, ""),
    (re.compile(r"^(.*/)?(?:\.git/hooks|\.husky|\.githooks)/(?!.*\.(?:sample|md|gitignore)$)(?!_/)[^/]+$"), _git_hook, ""),
    (re.compile(r"(?i)^(.*/)?[^/]+\.(?:csproj|vbproj|fsproj|vcxproj|proj|targets|props)$"), _msbuild, ""),
    (re.compile(r"^(.*/)?composer\.json$"), _composer, ""),
    (re.compile(r"^(.*/)?Cargo\.toml$"), _cargo, ""),
    (re.compile(r"^(.*/)?\.npmrc$"), _npmrc, ""),
    (re.compile(r"^(.*/)?(?:\.github/workflows/[^/]+\.ya?ml|\.gitlab-ci\.yml)$"), _workflow, ""),
]
_IS_REPO = re.compile(r"(?:^|/)(?:\.git/HEAD|\.gitignore|\.gitattributes|\.github/[^/]+)")
_SOURCE = re.compile(r"(?i)\.(?:[cm]?[jt]sx?|vue|svelte|py|rb|php|ps1|sh|bat|cmd|go|rs|cs|vb|fs|c|cc|cpp|cxx|h|hpp|java|kt|swift|lua|pl|gradle|(?:cs|vb|fs|vcx)proj|proj|targets|props|sln)$")
_SKIPPED = re.compile(r"(?:^|/)(?:tests?|__tests__|fixtures|testdata|docs?|examples?)/", re.I)


def _folder(name: str) -> str:
    got = str(PurePosixPath(name).parent)
    return "" if got == "." else got


def scan(res: dict[str, Any], files: _Files, own: list[str], where: str) -> bool:
    """Adds what the repository runs by itself. True when it is one, or has a file for that."""
    found = False
    for name in own[:50_000]:
        for rx, reader, _ in _PLACES:
            m = rx.match(name) if rx is not _INSTRUCTIONS else rx.search(name)
            if m:
                found = True
                base = (m[1] or "").rstrip("/") if rx is not _INSTRUCTIONS else re.sub(r"(?:^|/)(?:\.cursor|\.claude|\.github|\.windsurf)/.*$|(?:^|/)[^/]+$", "", name)
                if len(res["autorun"]) < MAX_COMMANDS:
                    reader(res, files, name, base, where)
                break
    for name in [n for n in own if _SOURCE.search(n) and not _SKIPPED.search(n)][:MAX_SOURCES]:
        _source(res, files, name, where)
    return found or bool(res["findings"]) or any(_IS_REPO.search(n) for n in own)
