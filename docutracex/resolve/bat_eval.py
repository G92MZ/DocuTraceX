"""Batch / cmd, evaluated statically: what a ``.bat`` builds and launches, without running it.

The script is walked line by line the way ``cmd.exe`` reads it: ``%var%`` expanded when a line is
read, ``!var!`` when a command runs, ``%var:~s,l%`` / ``%var:a=b%`` / ``set /a``, carets, ``&`` /
``&&`` / ``||`` / ``|``, parenthesised blocks, ``if`` / ``for`` (``/l``, lists, ``/f`` over text or a
file), ``goto`` / ``call :label``, ``call`` re-expansion and ``cmd /c "…"`` evaluated as a line of its
own. Files are kept in a virtual folder: ``echo … > x.vbs`` / ``>>``, ``type`` / ``more +N``,
``copy /b a+b c``, ``certutil -decode`` / ``-decodehex`` (the script's own file too: a base64 block
after the code), ``set /p v=<file``.

What it writes is a stage (a ``.vbs``, a ``.ps1``, an ``.exe`` decoded with certutil) with its
recipe; the commands it launches are followed by :mod:`.commands` (``powershell -enc`` / ``-c``,
``echo … | powershell -``, ``mshta``, ``certutil -urlcache``, ``bitsadmin``, ``curl``); a script it
wrote and then runs (``wscript x.vbs``, ``start x.exe``, ``call x.bat``) is said so. A command built
from something that only exists on the victim's machine (``for /f`` over a command's output, a
registry query, what the user types) is a dynamic call not resolved.

Bounded: lines executed, loop rounds, call depth and time.
"""

from __future__ import annotations

import re
import time
from typing import Any

from . import commands
from . import runtimes
from . import arith
from . import transforms as T
from .sinks import Sinks
from .value import Value

MAX_STEPS = 400_000
MAX_SECONDS = 20.0
MAX_LOOP = 100_000
MAX_CALL_DEPTH = 40
MAX_FILE = 64 * 1024 * 1024
MAX_VAR = 8191                  # cmd.exe's line limit: no variable / expanded line is longer
SCRIPT_PATH = "C:\\Users\\Public\\script.bat"

ENV = {"comspec": "C:\\WINDOWS\\system32\\cmd.exe", "windir": "C:\\WINDOWS", "systemroot": "C:\\WINDOWS",
       "programdata": "C:\\ProgramData", "public": "C:\\Users\\Public", "os": "Windows_NT",
       "systemdrive": "C:", "programfiles": "C:\\Program Files", "programfiles(x86)": "C:\\Program Files (x86)",
       "allusersprofile": "C:\\ProgramData", "commonprogramfiles": "C:\\Program Files\\Common Files",
       "pathext": ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC",
       "processor_architecture": "AMD64", "number_of_processors": "4", "random": "12345",
       "errorlevel": "0", "cd": "C:\\Users\\Public", "path": "C:\\WINDOWS\\system32;C:\\WINDOWS"}
ENV_MACHINE = ("temp", "tmp", "appdata", "localappdata", "userprofile", "username", "computername",
               "homepath", "userdomain", "homedrive", "logonserver", "date", "time")

_UNK = re.compile(r"\x01([^\x02]*)\x02")


def unk(why: str) -> str:
    return f"\x01{why}\x02"


_CMD_C = re.compile(r'(?is)(?:\s|cmd(?:\.exe)?"?)/[ck](?=[\s"%])\s*(.*)$')            # also cmd/c"…"


def _split_top(line: str) -> list[tuple[str, str]]:
    """``a & b && c || d | e`` → [(cmd, separator-before)], outside quotes, parentheses and carets."""
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    sep = ""
    q = False
    depth = 0
    i = 0
    n = len(line)
    while i < n:
        c = line[i]
        if c == "^" and not q and i + 1 < n:
            buf.append(c + line[i + 1])
            i += 2
            continue
        if c == '"':
            q = not q
        elif not q:
            if c == "(":
                depth += 1
            elif c == ")" and depth:
                depth -= 1
            elif depth == 0 and c in "&|":
                two = line[i:i + 2]
                out.append(("".join(buf), sep))
                buf = []
                if two in ("&&", "||"):
                    sep = two
                    i += 2
                    continue
                sep = c
                i += 1
                continue
        buf.append(c)
        i += 1
    out.append(("".join(buf), sep))
    return [(c, s) for c, s in out if c.strip() or s]


def _strip_carets(s: str) -> str:
    out = []
    q = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == '"':
            q = not q
        if c == "^" and not q and i + 1 < len(s):
            out.append(s[i + 1])
            i += 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


# ``mtq(Weekend(Cup(`` / ``RiSe Wrestling Scripts Decline``: words, and nothing that a command has (a path, an option, a dot)
_FILLER = re.compile(r"[A-Za-z]+(?:[ (]+[A-Za-z]+)*[ (]*")
_REAL = frozenset("""assoc attrib bitsadmin break bcdedit cacls call cd certutil chcp chdir chkdsk choice cipher cls cmd cmdkey color comp copy
cscript curl date defrag del dir diskpart dism doskey driverquery echo endlocal erase exit expand explorer extrac fc find findstr for forfiles
ftp ftype getmac goto gpresult gpupdate hostname icacls if ipconfig klist label logoff makecab md mkdir mklink mode more mountvol move mshta
msiexec net netsh netstat nltest notepad nslookup pause ping popd powershell print prompt pushd pwsh qprocess query quser qwinsta rd recover reg
regedit regini rem ren rename replace rmdir robocopy route rundll runas sc schtasks set setlocal setx sfc shift shutdown sort start subst
systeminfo takeown tar taskkill tasklist telnet tftp time timeout title tracert tree tscon type ver verify vol vssadmin w32tm waitfor wbadmin
wevtutil where whoami winget winrm winrs wmic wscript wusa xcopy""".split())
_SET_BLANK = re.compile(r"(?i)\s*@?set\s+([^\s=\"/][^=\"]*)=([ \t]+)$")
_BLOCK = re.compile(r"(?i)(?:^|[&|])\s*@?\(|\b(?:if|for|else|do)\b")


def _balance(s: str) -> int:
    d = 0
    q = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "^" and not q:
            i += 2
            continue
        if c == '"':
            q = not q
        elif not q:
            if c == "(":
                d += 1
            elif c == ")":
                d -= 1
        i += 1
    return d


class _Goto(Exception):
    def __init__(self, label: str) -> None:
        self.label = label


class _Exit(Exception):
    def __init__(self, b: bool) -> None:
        self.b = b


class Limit(Exception):
    pass


class Interp:
    def __init__(self, sinks: Sinks, source: str) -> None:
        self.sinks = sinks
        self.source = source
        self.env: dict[str, str] = dict(ENV)
        self.clip: str | None = None                       # ``… | clip``
        self.files: dict[str, dict[str, Any]] = {}
        self.steps = 0
        self.t0 = time.monotonic()
        self.errors: list[str] = []
        self.call_depth = 0
        self.ran: list[str] = []
        self.filler = False
        self.beside: dict[str, bytes | None] = {}
        self.lines: list[tuple[int, str]] = []
        self.labels: dict[str, int] = {}

    # -- program -------------------------------------------------------------------------------
    def load(self, code: str) -> None:
        code = code.replace("\r\n", "\n").replace("\r", "\n")
        raw = code.split("\n")
        words = sum(1 for x in raw if _FILLER.fullmatch(x.strip()) and re.split(r"[ (]", x.strip(), maxsplit=1)[0].lower() not in _REAL)
        self.filler = words >= 20 and words >= len(raw) // 5           # most of it is filler: those lines run nothing
        i = 0
        while i < len(raw):
            ln = i + 1
            text = raw[i]
            while text.endswith("^") and not text.endswith("^^") and i + 1 < len(raw):
                i += 1
                text = text[:-1] + raw[i]
            # a block: lines until the parentheses close. In ``word(word(`` they open nothing: it is the name of a
            # program that does not exist, the filler of a script that hides its commands among such lines
            if _balance(self._code_part(text)) > 0 and _BLOCK.search(text):
                parts = [text]
                bal = _balance(self._code_part(text))
                while bal > 0 and i + 1 < len(raw):
                    i += 1
                    parts.append(raw[i])
                    bal += _balance(self._code_part(raw[i]))
                text = "\n".join(parts)
            self.lines.append((ln, text))
            m = re.match(r"\s*:([^\s:+=;,]+)", text)
            if m and not text.lstrip().startswith("::"):
                self.labels.setdefault(m.group(1).lower(), len(self.lines) - 1)
            i += 1

    @staticmethod
    def _code_part(text: str) -> str:
        t = text.lstrip()
        if t.startswith("::") or re.match(r"(?i)@?rem(\s|$)", t):
            return ""
        return text

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise Limit("steps")
        if not self.steps & 0x3FF and time.monotonic() - self.t0 > MAX_SECONDS:
            raise Limit("time")

    def run(self) -> None:
        from . import argv
        # analysed as a stage: %1 … name the sample above it (resolve.argv)
        self.run_from(0, [f'"{argv.path_of(i)}"' for i in range(len(argv.PARENTS.get()))])
        self.finish()

    def run_from(self, pc: int, args: list[str]) -> None:
        visits: dict[int, int] = {}
        while 0 <= pc < len(self.lines):
            self.tick()
            ln, text = self.lines[pc]
            try:
                self.line(text, ln, args)
                pc += 1
            except _Goto as g:
                lab = g.label.lower().lstrip(":")
                if lab == "eof":
                    return
                if lab not in self.labels:
                    self.errors.append(f"line {ln}: goto to a missing label {g.label}")
                    return
                pc = self.labels[lab] + 1
                visits[pc] = visits.get(pc, 0) + 1
                if visits[pc] > 200:
                    return
            except _Exit as e:
                if e.b:
                    return
                raise

    # -- expansion ----------------------------------------------------------------------------------
    def expand(self, s: str, args: list[str], delayed: bool = False) -> str:
        if delayed:
            return re.sub(r"!([^!\r\n]+)!", lambda m: self._var(m.group(1), m.group(0), keep_unknown=False), s)

        # one left-to-right pass, as cmd.exe reads a line: %% → %, %0-%9 / %~f0 / %*, %var[:mod]%
        out: list[str] = []
        i = 0
        n = len(s)
        while i < n:
            c = s[i]
            if c != "%":
                out.append(c)
                i += 1
                continue
            if i + 1 < n and s[i + 1] == "%":
                out.append("%")
                i += 2
                continue
            m = re.match(r"%(~[a-z]*)?([0-9*])", s[i:])
            if m:
                out.append(self._arg(m.group(1) or "", m.group(2), args))
                i += m.end()
                continue
            j = s.find("%", i + 1)
            if j == -1 or "\n" in s[i:j]:
                out.append("%")
                i += 1
                continue
            out.append(self._var(s[i + 1:j], s[i:j + 1], keep_unknown=False))
            i = j + 1
        res = "".join(out)
        if len(res) > 4 * MAX_VAR and len(res) > len(s) * 4:
            raise Limit("expanded line too long")
        return res

    def _arg(self, mods: str, d: str, args: list[str]) -> str:
        if d == "*":
            return " ".join(args)
        k = int(d)
        if k == 0:
            if "dp" in mods:
                return "C:\\Users\\Public\\"
            if "nx" in mods or mods == "~n":
                return "script.bat" if "x" in mods else "script"
            return SCRIPT_PATH
        v = args[k - 1] if k - 1 < len(args) else ""
        return v.strip('"') if mods else v

    def _var(self, spec: str, whole: str, keep_unknown: bool = True) -> str:
        m = re.match(r"([^:]+)(:.*)?$", spec)
        if not m:
            return whole
        name, mod = m.group(1), m.group(2) or ""
        low = name.lower()
        if low in self.env:
            val = self.env[low]
        elif low in ENV_MACHINE:
            if mod:
                return unk(f"a part of %{name.upper()}% on the victim's machine")
            return f"%{name.upper()}%"
        else:
            # set by a command of its own line (cmd /c "set x=…&& cmd /c %x%"): the inner cmd will know it
            return whole if keep_unknown or re.search(rf"(?i)\bset\s+\"?{re.escape(name)}=", self.source) and len(self.source.splitlines()) < 4 else ""
        if not mod:
            return val
        if mod.startswith(":~"):
            nums = [x.strip() for x in mod[2:].split(",")]
            try:
                start = int(nums[0])
                if start < 0:
                    start = max(0, len(val) + start)
                if len(nums) > 1 and nums[1] != "":
                    ln = int(nums[1])
                    return val[start:start + ln] if ln >= 0 else val[start:len(val) + ln]
                return val[start:]
            except ValueError:
                return whole
        if "=" in mod:
            find, _, repl = mod[1:].partition("=")
            if find.startswith("*") and len(find) > 1:
                j = val.lower().find(find[1:].lower())
                return repl + val[j + len(find) - 1:] if j >= 0 else val
            if find:
                return re.sub(re.escape(find), lambda _m: repl, val, flags=re.I)
        return val

    # -- one line ------------------------------------------------------------------------------------
    def line(self, text: str, ln: int, args: list[str]) -> None:
        t = text.strip()
        if not t or t.startswith("::") or t.startswith(":"):
            return
        t = t.lstrip("@").strip()
        if _SET_BLANK.match(text):
            t = text.lstrip()
        if re.match(r"(?i)rem(\s|$)", t):
            return
        t = self.expand(t, args)
        self.commands(t, ln, args)

    def commands(self, t: str, ln: int, args: list[str]) -> None:
        parts = _split_top(t)
        i = 0
        last_ok = True
        while i < len(parts):
            cmd, sep = parts[i]
            if sep == "&&" and not last_ok:
                i += 1
                continue
            if sep == "||" and last_ok:
                i += 1
                continue
            # a pipe: what the left side prints goes to the right side's input
            if i + 1 < len(parts) and parts[i + 1][1] == "|":
                left_out = self.command(cmd, ln, args, capture=True)
                i += 1
                while i + 1 < len(parts) and parts[i + 1][1] == "|":            # type x | findstr y | more +1 | powershell -
                    left_out = self._filter(parts[i][0], left_out if isinstance(left_out, str) else None, args)
                    i += 1
                self.pipe(left_out, parts[i][0], ln, args)
                i += 1
                continue
            r = self.command(cmd, ln, args)
            last_ok = r is not False
            i += 1

    def pipe(self, data: str | None, right: str, ln: int, args: list[str]) -> None:
        r = self.expand(_strip_carets(right.strip()), args, delayed=True)
        w = self._word(r)
        if not isinstance(data, str):          # the left side printed nothing known (it returned a status)
            data = None
        sr = _SELF_READ.search(r) if data and w in ("powershell", "pwsh") else None
        if sr:                                  # ``… | powershell … $l=@($input); $l[N..]``: the lines from N on
            tail = "\n".join(data.lstrip("\ufeff").splitlines()[int(sr.group(1)):])
            if tail.strip():
                commands._stage(self.sinks, tail, ("batch line", f"the lines from {int(sr.group(1)) + 1} on of what "
                                                   "is piped into powershell ($input)"), "powershell", ln, ".ps1")
            return
        if data and w in ("powershell", "pwsh") and re.search(r"(?i)(?:^|\s)-(?:c(?:ommand)?\s+)?-(\s|$)|\s-\s*$|^\S+\s*$|-noni|-nop", r):
            self._ps_stage(data, (f"echo … | {w} -",), ln, "piped into powershell (stdin)")
            return
        if data and w == "clip":
            self.clip = data
            return
        if data and w in ("powershell", "pwsh") and self._ps_given(r, ln, data):
            return
        if data and w in _FILTERS:
            cut, out_path, append, _in = self._redirects(r)
            out = self._filter(cut, data, args)
            if out_path and out:
                self.store(self.expand(out_path, args, delayed=True), out, append, (), f"{w} (piped)")
            return
        if data and w in ("cmd",):
            for ln2 in data.splitlines():
                self.commands(self.expand(ln2, args), ln, args)
            return
        self.command(right, ln, args)

    # -- what a command prints -----------------------------------------------------------------------
    def _filter(self, cmd: str, data: str | None, args: list[str]) -> str | None:
        """What ``findstr`` / ``find`` / ``more`` / ``sort`` print of what they are given (``data``: their input, or the file they name)."""
        cmd = self.expand(_strip_carets(cmd.strip().lstrip("@")), args, delayed=True)
        w = self._word(cmd)
        if w not in _FILTERS:
            return None
        words = [x.replace('"', "") if x[:1] == "/" else x for x in re.findall(r'(?:"[^"]*"|[^\s"])+', cmd)[1:]]
        options = [x for x in words if x[:1] == "/"]
        others = [x.strip('"') for x in words if x[:1] != "/"]
        flags = {c for x in options if x[1:2].lower() not in ("c", "g", "f", "d", "a") for c in x[1:].lower()}
        if w == "more":
            skip = next((int(x[1:]) for x in others if re.fullmatch(r"\+\d{1,7}", x)), 0)
            data = data if data is not None else self.read(next((x for x in others if x[:1] != "+"), ""))
            return None if data is None else "\n".join(data.replace("\r\n", "\n").split("\n")[skip:])
        if w == "sort":
            data = data if data is not None else self.read(others[0]) if others else None
            return None if data is None else "\n".join(sorted(data.replace("\r\n", "\n").split("\n"), key=str.lower, reverse="r" in flags))
        given = [x[3:] for x in options if x[:3].lower() == "/c:"]
        if not given:
            if not others:
                return None
            given = [others[0]] if w == "find" else others[0].split()
            others = others[1:]
        if data is None:
            got = [t for f in others[:20] if (t := self.read(f)) is not None]
            if not got:
                return None
            data = "\n".join(got)
        if len(data) > 32 << 20 or len(given) > 200:
            raise Limit("findstr")
        plain = w == "find" or "l" in flags or (any(x[:3].lower() == "/c:" for x in options) and "r" not in flags) \
            or ("r" not in flags and not any(re.search(r"[.*^$\[\]\\]", g) for g in given))
        try:
            fold = "i" in flags
            words_ = [g.lower() if fold else g for g in given]
            rx = [] if plain else [_Findstr(g, flags) for g in given]
        except re.error:
            return None
        out = []
        for n, line in enumerate(data.replace("\r\n", "\n").split("\n"), 1):
            self.tick()
            if plain:
                here = line.lower() if fold else line
                hit = any(here == g if "x" in flags or ("b" in flags and "e" in flags) else here.startswith(g) if "b" in flags else here.endswith(g) if "e" in flags else g in here for g in words_)
            else:
                self.steps += len(line) >> 6
                hit = any(x.search(line) for x in rx)
            if hit != ("v" in flags):
                out.append(f"{n}:{line}" if "n" in flags else line)
        return "\n".join(out)

    def output_of(self, cmd: str, args: list[str]) -> str | None:
        """What a command inside ``for /f ('…')`` prints, when it only reads what this script has: its own file, one it wrote, its variables."""
        parts = _split_top(_strip_carets(cmd) if "^" in cmd else cmd)
        data: str | None = None
        for n, (one, sep) in enumerate(parts[:12]):
            one = one.strip()
            if n and sep != "|":
                return None
            w = self._word(one)
            if w in _FILTERS:
                data = self._filter(one, data, args)
            elif w in ("type", "echo", "echo.") and not n:
                got = self.command(one, 0, args, capture=True)
                data = got if isinstance(got, str) else None
            elif w == "set" and not n:                                          # set PRE: the variables that start so
                name = one.split(None, 1)[1].strip().strip('"').lower() if " " in one else ""
                data = "\n".join(f"{k}={v}" for k, v in sorted(self.env.items()) if k.startswith(name) and isinstance(v, str)) if "=" not in name else None
            elif w == "cmd" and not n and (m := _CMD_C.search(one)):
                data = self.output_of(m.group(1).strip().strip('"'), args)
            else:
                return None
            if data is None:
                return None
        return data

    def _ps_self(self, cmd: str, ln: int) -> bool:
        """``powershell … ReadAllLines('%~f0') …``: PowerShell takes its code out of this same file. It is followed here, where the file is."""
        code = commands.ps_inline(cmd) if SCRIPT_PATH.lower() in cmd.lower() else ""
        if not code:
            return False
        from . import argv
        from .ps_eval import Interp as PS
        tok = argv.PARENTS.set((("script.bat", self.source), *argv.PARENTS.get()))
        try:
            it = PS(Sinks("powershell"), re.sub("(?i)" + re.escape(SCRIPT_PATH), lambda _m: argv.path_of(0), code))
            it.run(it.source)
        except RecursionError:
            return False
        finally:
            argv.PARENTS.reset(tok)
        found = [s for s in it.sinks.stages if s.depth == 0]
        for s in found:
            s.recipe = ("batch line", "PowerShell reads this same file (%~f0)", *s.recipe)
            s.ext = s.ext or (".ps1" if s.kind == "exec" else "")
            self.sinks._add(s)
        for d in it.sinks.downloads:
            if d not in self.sinks.downloads:
                self.sinks.downloads.append(d)
        return bool(found)

    def _ps_given(self, cmd: str, ln: int, stdin: str | None = None) -> bool:
        """``set x=<code>&& powershell iex $env:x``, ``echo <code>| powershell iex $input``, ``… | clip && powershell …``: the
        PowerShell command is evaluated with what this script gave it, and the code it runs is the stage."""
        code = commands.ps_inline(cmd)
        if not code:
            return False
        plain = re.sub(r"[`'\"+\s]", "", code).lower()
        env = {k: v for k, v in self.env.items() if isinstance(v, str) and len(v) >= 12 and not _UNK.search(v)}
        if stdin is None and self.clip is None and not env:
            return False
        if not re.search(r"env|input|clipboard|\{0\}", plain) and not any(k in plain for k in env):
            return False
        from .ps_eval import Interp, PSList
        it = Interp(Sinks("powershell"), code)
        it.scopes[0].update({f"env:{k}": v for k, v in env.items()})
        if stdin is not None:
            it.scopes[0]["input"] = PSList([stdin])
        it.clipboard = self.clip
        try:
            it.run(code)
        except RecursionError:
            return False
        given = [*env.values(), stdin, self.clip]
        ran = next((st for st in it.sinks.stages if st.kind == "exec" and isinstance(st.data, str)
                    and any(g and st.data.strip() == g.strip() for g in given)), None)
        if ran is None:
            return False
        how = ("its standard input" if stdin is not None and ran.data.strip() == stdin.strip() else
               "the clipboard" if self.clip and ran.data.strip() == self.clip.strip() else
               f"the variable %{next(k for k, v in env.items() if v.strip() == ran.data.strip())}%")
        self._ps_stage(ran.data, ("batch line", f"given to PowerShell in {how}"), ln, f"powershell ({how})")
        return True

    @staticmethod
    def _word(cmd: str) -> str:
        m = re.match(r'\s*"?([^\s"]+)', cmd)
        if not m:
            return ""
        w = m.group(1).replace("/", "\\").rsplit("\\", 1)[-1].lower()
        return re.sub(r"\.(exe|com|bat|cmd)$", "", w)

    def command(self, cmd: str, ln: int, args: list[str], capture: bool = False) -> Any:  # noqa: C901, PLR0911, PLR0912
        self.tick()
        blank = _SET_BLANK.match(cmd)                 # ``set gap= ``: the blanks are the value
        if blank:
            self.env[self.expand(blank[1], args, delayed=True).strip().lower()] = blank[2]
            return True
        cmd = cmd.strip()
        if not cmd:
            return True
        cmd = cmd.lstrip("@").strip()
        if self.filler and _FILLER.fullmatch(cmd) and re.split(r"[ (]", cmd, maxsplit=1)[0].lower() not in _REAL:
            return True
        # parenthesised group
        if cmd.startswith("(") and cmd.endswith(")"):
            out = []
            for sub in self._block_lines(cmd[1:-1]):
                r = self.command_line(sub, ln, args, capture)
                if capture and isinstance(r, str):
                    out.append(r)
            return "\r\n".join(out) if capture else True
        low = cmd.lower()
        if re.match(r"if\b", low):
            return self.if_(cmd[2:].strip(), ln, args, capture)
        if re.match(r"for\b", low):
            return self.for_(cmd, ln, args)
        # cmd /c "…": a line of its own (its !vars! expand as its own commands run)
        if self._word(_strip_carets(cmd)) == "cmd" or re.match(r'(?i)"?(?:[^\s"/]*\\)?cmd(?:\.exe)?"?/[ck]', cmd):
            m = _CMD_C.search(cmd)
            if m:
                inner = m.group(1).strip()
                if len(inner) >= 2 and inner[0] == '"' and inner.endswith('"'):
                    inner = inner[1:-1]
                if re.search(r"%\w+%", inner):          # %x% that an earlier command of the same line set
                    inner = self.expand(inner, args)
                self.commands(inner, ln, args)
            return True
        # redirections
        cmd, out_path, append, in_path = self._redirects(cmd)
        out_path = self.expand(out_path, args, delayed=True) if out_path else ""
        in_path = self.expand(in_path, args, delayed=True) if in_path else ""
        cmd = self.expand(_strip_carets(cmd), args, delayed=True)
        w = self._word(cmd)
        rest = cmd.split(None, 1)[1] if len(cmd.split(None, 1)) > 1 else ""
        out: str | None = None
        if w in ("echo", "echo.", "echo:") or re.match(r"(?i)echo[.:(/\\,;=+\[\]]", cmd):
            body = re.sub(r"(?i)^echo[.:(/\\,;=+\[\]\s]?", "", cmd, count=1)
            if body.strip().lower() in ("on", "off") and not out_path:
                return True
            out = body.rstrip(" ") if out_path or capture else None
            if out is None:
                return True
        elif w == "set":
            said = re.match(r'(?i)\s*/p\s+"?\s*=\s*"?(.*?)"?\s*$', rest)
            if said and out_path:                       # set /p ="MZ" > x <nul : writes the two letters, with no line end
                self.store(out_path, said[1].encode("latin-1", "replace"), append, (), "set /p")
                return True
            self.set_(rest, ln, in_path)
            return True
        elif w in ("extrac32", "expand"):
            self.cabinet(rest, ln)
            return True
        elif w == "findstr" and out_path and re.search(r"(?i)(?:^|\s)/v\b", rest):
            kept = self.without_lines(rest)
            if kept is not None:
                self.store(out_path, kept, append, (), "findstr /v")
            return True
        elif w in ("find", "findstr", "sort") and (capture or out_path):
            out = self._filter(cmd, self.read(in_path) if in_path else None, args)
            if out is None:
                return True
            if out_path:
                named = [a.strip('"') for a in self._args(rest) if a[:1] != "/"]
                self.store(out_path, out, append, self._rec(named[-1]) if named else (), w)
                return True
        elif w in ("setlocal", "endlocal", "title", "color", "cls", "chcp", "pause", "timeout", "ping", "mode",
                   "prompt", "verify", "rem", "pushd", "popd", "cd", "chdir", "md", "mkdir", "attrib", "taskkill",
                   "tasklist", "choice", "shift", "ver", "vol", "netsh", "sc", "schtasks", "net", "whoami", "ipconfig",
                   "systeminfo", "tree", "dir", "label", "find", "findstr", "sort", "assoc", "ftype", "reg", "wmic"):
            if w in ("reg", "wmic", "schtasks", "sc", "net", "whoami", "systeminfo", "ipconfig", "find", "findstr"):
                self.sinks.step(ln, f"{w}", Value("str", cmd[:200]))
            if w == "reg" and " query" in cmd.lower():
                return unk(f"a registry query on the victim's machine ({cmd[:80]})") if capture else True
            return True
        elif w == "goto":
            raise _Goto(rest.strip().split()[0] if rest.strip() else "eof")
        elif w == "exit":
            raise _Exit("/b" in rest.lower())
        elif w == "call":
            r = rest.strip()
            if r.startswith(":"):
                lab = r.split()[0][1:].lower()
                if lab in self.labels and self.call_depth < MAX_CALL_DEPTH:
                    self.call_depth += 1
                    try:
                        self.run_from(self.labels[lab] + 1, self._args(r.split(None, 1)[1] if len(r.split(None, 1)) > 1 else ""))
                    finally:
                        self.call_depth -= 1
                return True
            # "call" expands the line once more (call set x=%%y%%)
            return self.command(self.expand(r, args), ln, args, capture)
        elif w in ("type", "more"):
            m = re.match(r"(?i)\s*(?:\+(\d+)\s+)?(.+)$", rest)
            skip = int(m.group(1)) if m and m.group(1) else 0
            path = m.group(2).strip().strip('"') if m else ""
            data = self.read(path)
            if data is None:
                return True
            out = "\n".join(data.replace("\r\n", "\n").split("\n")[skip:])
            rec = self._rec(path) + ((f"more +{skip}",) if skip else ())
            if out_path:
                self.store(out_path, out, append, rec, f"{w} {path}")
                return True
            return out if capture else True
        elif w == "copy" or w == "xcopy" or w == "move":
            self.copy(rest, w)
            return True
        elif w in ("del", "erase"):
            return True
        elif w == "ren" or w == "rename":
            p = re.findall(r'"[^"]+"|\S+', rest)
            if len(p) >= 2:
                src = self.files.pop(p[0].strip('"').lower(), None)
                if src is not None:
                    base = p[0].strip('"').rsplit("\\", 1)[0] + "\\" if "\\" in p[0] else ""
                    newp = base + p[1].strip('"')
                    src["path"] = newp
                    self.files[newp.lower()] = src
            return True
        elif w == "certutil":
            self.certutil(cmd, ln)
            return True
        elif w == "cmd":
            m = _CMD_C.search(cmd)
            if m:
                inner = m.group(1).strip()
                if len(inner) >= 2 and inner[0] == '"' and inner[-1] == '"':
                    inner = inner[1:-1]
                if "/v" in cmd.lower()[:m.start()].lower():
                    pass
                self.commands(inner, ln, args)
            return True
        elif w == "start":
            r = re.sub(r'^\s*(?:"[^"]*"\s*)?', "", rest)
            r = re.sub(r"(?i)^(?:/(?:b|min|max|wait|high|low|normal|realtime|abovenormal|belownormal|separate|shared)\s+|/d\s+\S+\s+)+", "", r)
            return self.command(r, ln, args)
        elif w in ("wscript", "cscript", "mshta", "rundll32", "regsvr32", "msiexec") or self._is_file_run(w, cmd):
            self.run_file(cmd, w, ln)
            return True
        else:
            if w in ("powershell", "pwsh") and self._ps_given(cmd, ln):
                return True
            if w in ("powershell", "pwsh"):
                self._ps_self(cmd, ln)
            if not self._launch(cmd, ln):
                self.run_file(cmd, w, ln, launch=False)
            return True
        if out is not None:
            if out_path:
                self.store(out_path, out, append, (), "echo")
                return True
            return out
        return True

    def command_line(self, sub: str, ln: int, args: list[str], capture: bool = False) -> Any:
        res: Any = True
        outs = []
        for one in self._block_lines(sub):
            for c, _sep in _split_top(one.strip()):
                r = self.command(c, ln, args, capture)
                if capture and isinstance(r, str):
                    outs.append(r)
                res = r
        return "\r\n".join(outs) if capture and outs else res

    @staticmethod
    def _block_lines(sub: str) -> list[str]:
        """The lines of a block, a nested ( … ) kept whole."""
        out: list[str] = []
        cur: list[str] = []
        bal = 0
        for line in sub.split("\n"):
            cur.append(line)
            bal += _balance(line)
            if bal <= 0:
                one = "\n".join(cur).strip()
                if one:
                    out.append(one)
                cur, bal = [], 0
        if cur and "\n".join(cur).strip():
            out.append("\n".join(cur).strip())
        return out

    def _is_file_run(self, w: str, cmd: str) -> bool:
        first = re.match(r'\s*"?([^"\s]+)', cmd)
        return bool(first and first.group(1).lower() in self.files)

    def _args(self, s: str) -> list[str]:
        return re.findall(r'"[^"]*"|\S+', s)

    def _redirects(self, cmd: str) -> tuple[str, str, bool, str]:
        out_path, append, in_path = "", False, ""
        # outside quotes: [n]>> file, [n]> file, < file
        pat = re.compile(r'(?<!\^)(\d?)(>>|>|<)\s*("[^"]*"|[^\s&|<>]+)')
        q = False
        res = []
        i = 0
        while i < len(cmd):
            c = cmd[i]
            if c == '"':
                q = not q
            if not q and c in "<>0123456789" and (c in "<>" or (i + 1 < len(cmd) and cmd[i + 1] in "<>")):
                m = pat.match(cmd, i)
                if m:
                    target = m.group(3).strip('"')
                    if m.group(2) == "<":
                        in_path = target
                    elif m.group(1) in ("", "1") and target.lower() not in ("nul", "&1", "&2"):
                        out_path, append = target, m.group(2) == ">>"
                    i = m.end()
                    continue
            res.append(c)
            i += 1
        return "".join(res).strip(), out_path, append, in_path

    # -- set --------------------------------------------------------------------------------------------
    def set_(self, rest: str, ln: int, in_path: str) -> None:
        r = rest.strip()
        m = re.match(r"(?i)/a\s+(.*)$", r)
        if m:
            self.set_a(m.group(1).strip().strip('"'))
            return
        m = re.match(r"(?i)/p\s+(.*)$", r)
        if m:
            name, _, _prompt = m.group(1).strip().strip('"').partition("=")
            if in_path:
                data = self.read(in_path)
                self.env[name.strip().lower()] = (data or "").replace("\r\n", "\n").split("\n")[0] if data is not None \
                    else unk(f"the first line of {in_path}")
            else:
                self.env[name.strip().lower()] = unk("what the user types")
            return
        if r.startswith('"'):
            end = r.rfind('"')
            r = r[1:end] if end > 0 else r[1:]
        if "=" not in r:
            return
        name, _, val = r.partition("=")
        name = name.strip().lower()
        if not name:
            return
        if len(val) > MAX_VAR:
            # cmd refuses a line over 8191 characters: the variable is not set
            if not any("cmd's limit" in e for e in self.errors):
                self.errors.append(f"line {ln}: a value over {MAX_VAR} characters (cmd's limit) is not set")
            return
        if name == "node_options":
            runtimes.node_options(self.sinks, val, (), ln)
        if val:
            self.env[name] = val
        else:
            self.env.pop(name, None)

    def set_a(self, expr: str) -> None:
        for part in expr.split(","):
            m = re.match(r"\s*([A-Za-z_][\w.$#@]*)\s*([-+*/%&|^]|<<|>>)?=(.*)$", part)
            if not m:
                continue
            name, op, rhs = m.group(1).lower(), m.group(2), m.group(3)
            v = self._arith(rhs)
            if v is None:
                continue
            if op:
                cur = self._arith(self.env.get(name, "0")) or 0
                try:
                    v = {"+": lambda: arith.plus(cur, v), "-": lambda: arith.check(cur - v), "*": lambda: arith.times(cur, v),
                         "/": lambda: int(cur / v) if v else 0, "%": lambda: cur % v if v else 0,
                         "&": lambda: cur & v, "|": lambda: cur | v, "^": lambda: cur ^ v,
                         "<<": lambda: arith.shift_left(cur, v), ">>": lambda: cur >> v}[op]()
                except (OverflowError, ValueError):       # out of bounds, or a negative shift
                    continue
            self.env[name] = str(v)

    def _arith(self, s: str) -> int | None:
        def var(m: re.Match) -> str:
            v = self.env.get(m.group(0).lower(), "0")
            return v if re.fullmatch(r"-?\d+", v.strip()) else "0"
        e = re.sub(r"(?<![0-9A-Fa-fxX])[A-Za-z_][\w.$#@]*", var, s)
        e = re.sub(r"\b0[xX]([0-9a-fA-F]+)\b", lambda m: str(int(m.group(1), 16)), e)
        e = re.sub(r"\b0([0-7]+)\b", lambda m: str(int(m.group(1), 8)), e)
        if not re.fullmatch(r"[\d\s+\-*/%()&|^<>~!]*", e):
            return None
        e = e.replace("/", "//")
        try:
            return int(arith.evaluate(e))
        except Exception:  # noqa: BLE001
            return None

    # -- if / for ---------------------------------------------------------------------------------------
    def if_(self, rest: str, ln: int, args: list[str], capture: bool) -> Any:  # noqa: C901
        r = rest.strip()
        neg = False
        ci = False
        while True:
            m = re.match(r"(?i)(/i|not)\s+", r)
            if not m:
                break
            if m.group(1).lower() == "not":
                neg = not neg
            else:
                ci = True
            r = r[m.end():]
        cond: bool | None
        m = re.match(r"(?i)(exist|defined)\s+(\"[^\"]*\"|\S+)\s*", r)
        if m:
            what = m.group(2).strip('"')
            if m.group(1).lower() == "defined":
                cond = self.env.get(what.lower()) is not None
            else:
                cond = True if what.lower() in self.files else None
            body = r[m.end():]
        else:
            m = re.match(r"(?i)errorlevel\s+(\d+)\s*", r)
            if m:
                cond = int(m.group(1)) <= 0
                body = r[m.end():]
            else:
                m = re.match(r'(?i)("[^"]*"|[^\s=]+)\s*(==|\s(?:equ|neq|lss|leq|gtr|geq)\s)\s*("[^"]*"|\S+)\s*', r)
                if not m:
                    return True
                a, op, b = m.group(1), m.group(2).strip().lower(), m.group(3)
                a, b = self.expand(a, args, True), self.expand(b, args, True)
                if _UNK.search(a + b):
                    cond = None
                else:
                    if op == "==":
                        cond = (a.lower() == b.lower()) if ci else a == b
                    else:
                        x, y = a.strip('"'), b.strip('"')
                        try:
                            xi, yi = int(x), int(y)
                            cond = {"equ": xi == yi, "neq": xi != yi, "lss": xi < yi, "leq": xi <= yi,
                                    "gtr": xi > yi, "geq": xi >= yi}[op]
                        except ValueError:
                            cond = {"equ": x == y, "neq": x != y, "lss": x < y, "leq": x <= y, "gtr": x > y, "geq": x >= y}[op]
                body = r[m.end():]
        then, els = self._then_else(body)
        if cond is not None and neg:
            cond = not cond
        if cond is None:
            # depends on the machine: both ways
            for b in (then, els):
                if b:
                    try:
                        self.command_line(b, ln, args)
                    except _Exit:
                        pass
            return True
        b = then if cond else els
        if b:
            return self.command_line(b, ln, args, capture)
        return True

    @staticmethod
    def _then_else(body: str) -> tuple[str, str]:
        body = body.strip()
        if body.startswith("("):
            d = 0
            q = False
            for i, c in enumerate(body):
                if c == '"':
                    q = not q
                elif not q and c == "(":
                    d += 1
                elif not q and c == ")":
                    d -= 1
                    if d == 0:
                        then = body[1:i]
                        rest = body[i + 1:].strip()
                        m = re.match(r"(?i)else\s*(.*)$", rest, re.S)
                        els = m.group(1).strip() if m else ""
                        if els.startswith("(") and els.endswith(")"):
                            els = els[1:-1]
                        return then, els
            return body[1:], ""
        m = re.search(r"(?i)\s+else\s+", body)
        if m:
            return body[:m.start()], body[m.end():]
        return body, ""

    def for_(self, cmd: str, ln: int, args: list[str]) -> Any:  # noqa: C901
        m = re.match(r'(?is)for\s+(/[lfdr])?\s*(?:("[^"]*"|[^%\s]\S*)\s+)?%%?([A-Za-z])\s+in\s*\((.*?)\)\s*do\s+(.+)$', cmd)
        if not m:
            return True
        sw = (m.group(1) or "").lower()
        opts = (m.group(2) or "").strip('"')
        var = m.group(3)
        src = self.expand(m.group(4).strip(), args, delayed=True)
        body = m.group(5).strip()
        if body.startswith("(") and body.endswith(")"):
            body = body[1:-1]
        items: list[str] = []
        if sw == "/l":
            nums = [x for x in re.split(r"[,\s]+", src) if x]
            try:
                a, s, b = (int(x) for x in nums[:3])
            except ValueError:
                return True
            if s == 0:
                return True
            i = a
            while (i <= b) if s > 0 else (i >= b):
                items.append(str(i))
                i += s
                if len(items) > MAX_LOOP:
                    break
        elif sw == "/f":
            items = self._for_f(src, opts, var)
            if items is None:
                return True
        else:
            items = re.findall(r'"[^"]*"|[^\s,;=]+', src)
        vars_ = self._for_vars(opts, var) if sw == "/f" else [var]
        for it in items[:MAX_LOOP]:
            self.tick()
            line = body
            values = it if isinstance(it, list) else [it]
            for v, val in zip(vars_, values):
                line = re.sub(rf"%%~?{re.escape(v)}|%~?{re.escape(v)}(?![A-Za-z0-9])", lambda _m, val=val: val, line)
            for v in vars_[len(values):]:
                line = re.sub(rf"%%~?{re.escape(v)}", "", line)
            self.command_line(line, ln, args)
        return True

    @staticmethod
    def _for_vars(opts: str, var: str) -> list[str]:
        m = re.search(r"(?i)tokens=([\d,\-*]+)", opts)
        n = 1
        if m:
            spec = m.group(1)
            n = 0
            for part in spec.split(","):
                if "-" in part:
                    a, b = part.split("-")
                    n += int(b) - int(a) + 1
                elif part == "*":
                    n += 1
                elif part:
                    n += 1
            if spec.endswith("*") and not spec.endswith(",*"):
                n += 1
        return [chr(ord(var) + i) for i in range(max(1, n))]

    def _for_f(self, src: str, opts: str, var: str) -> list | None:
        back = "usebackq" in opts.lower()                   # `command`, 'text', "file"
        if back and src.startswith("'"):
            src = '"' + src.strip("'") + '"'
            back = False
        got = self.output_of(src[1:].rstrip()[:-1], []) if src[:1] in "'`" and len(src) > 2 else None
        if got is not None:
            src, text = "", got
        elif src.startswith("'") or src.startswith("`"):
            # a command's output: only the machine knows it
            self.env_for_unknown = True
            return [[unk(f"the output of {src.strip(chr(39) + '`')[:80]}")] * 8]
        if got is not None:
            pass
        elif src.startswith('"') and not back:
            text = src.strip('"')
        else:
            data = self.read(src.strip('"'))
            if data is None:
                return [[unk(f"the content of {src}")] * 8]
            text = data
        dm = re.search(r"(?i)delims=([^\"]*?)(?:\s+\w+=|$)", opts)
        delims = dm.group(1) if dm else " \t"
        tm = re.search(r"(?i)tokens=([\d,\-*]+)", opts)
        skip = re.search(r"(?i)skip=(\d+)", opts)
        lines = text.replace("\r\n", "\n").split("\n")[int(skip.group(1)) if skip else 0:]
        out = []
        for line in lines:
            if not line.strip():
                continue
            toks = [t for t in (re.split("[" + re.escape(delims) + "]+", line) if delims else [line]) if t != ""]
            if tm:
                want: list[int] = []
                rest = False
                for part in tm.group(1).split(","):
                    if "-" in part:
                        a, b = part.split("-")
                        want += list(range(int(a), int(b) + 1))
                    elif part == "*":
                        rest = True
                    elif part.rstrip("*").isdigit():
                        want.append(int(part.rstrip("*")))
                vals = [toks[i - 1] if i - 1 < len(toks) else "" for i in want]
                if rest or tm.group(1).endswith("*"):
                    vals.append(_after(line, delims, max(want or [0])))
                out.append(vals)
            else:
                out.append([toks[0] if toks else ""])
        return out

    # -- files ---------------------------------------------------------------------------------------------
    def norm(self, path: str) -> str:
        return path.strip().strip('"').lower()

    def read(self, path: str) -> str | None:
        p = self.norm(path)
        if p in (SCRIPT_PATH.lower(), "script.bat") or p.endswith("\\script.bat"):
            return self.source
        f = self.files.get(p)
        if f is None:
            from . import argv
            text = argv.text_of(path)          # the sample above this stage, named by an argument
            if text is not None:
                return text
            beside = self._beside(p)
            return None if beside is None else beside.decode("latin-1")
        d = f["data"]
        return d if isinstance(d, str) else d.decode("latin-1")

    def _beside(self, p: str) -> bytes | None:
        """A file that came with the script (kept: a script reads each one once or twice)."""
        name = re.split(r"[\\/]", p)[-1]
        if name not in self.beside:
            from . import argv
            self.beside[name] = argv.sibling(name)
        return self.beside[name]

    def _bytes(self, path: str) -> bytes | None:
        """The content of a file as it is: one the script wrote (by its name too, after a ``cd``), or one beside it."""
        p = self.norm(path)
        f = self.files.get(p) or next((x for k, x in self.files.items() if re.split(r"[\\/]", k)[-1] == re.split(r"[\\/]", p)[-1]), None)
        if f is not None:
            return f["data"].encode("latin-1", "replace") if isinstance(f["data"], str) else f["data"]
        got = self._beside(p)
        if got is None:
            text = self.read(path)
            return None if text is None else text.encode("latin-1", "replace")
        return got

    def _place(self, path: str) -> str:
        """The name of the file it already wrote that this one is (``8061\\x.pif`` is ``x.pif`` after ``cd 8061``)."""
        p = self.norm(path)
        base = re.split(r"[\\/]", p)[-1]
        return p if p in self.files else next((k for k in self.files if re.split(r"[\\/]", k)[-1] == base), p)

    def cabinet(self, rest: str, ln: int) -> None:
        """``extrac32 /y x.cab *.*`` / ``expand x.cab -F:* .``: the files of a cabinet that came with the script."""
        for a in self._args(re.sub(r"(?i)(?:^|\s)[/-][a-z]\b(?::\S*)?", " ", rest))[:1]:
            raw = self._bytes(a.strip('"'))
            at = raw.find(b"MSCF") if raw else -1
            if raw is None or at < 0:
                continue
            import tempfile
            from pathlib import Path

            from ..unlock import _cab_extract
            with tempfile.TemporaryDirectory() as tmp:
                src = Path(tmp) / "a.cab"
                src.write_bytes(raw[at:])
                try:
                    got = _cab_extract(src, Path(tmp) / "out", None)
                except Exception as exc:  # noqa: BLE001 - a damaged one: said, and the rest goes on
                    self.errors.append(f"line {ln}: cabinet: {exc}"[:200])
                    continue
                for e in got:
                    if e.get("file"):
                        self.beside[re.split(r"[\\/]", str(e["name"]))[-1].lower()] = Path(e["file"]).read_bytes()
            self.sinks.step(ln, "opens a cabinet", Value("str", a))

    def without_lines(self, rest: str) -> bytes | None:
        """``findstr /V "mark" file``: the file without the lines that have the mark (the usual way to keep a program in a
        text file whose first line is not its own)."""
        words = [w.replace('"', "") if w[:1] == "/" else w for w in re.findall(r'(?:"[^"]*"|[^\s"])+', rest)]
        options = [w for w in words if w[:1] == "/"]
        others = [w.strip('"') for w in words if w[:1] != "/"]
        literal = next((w[3:] for w in options if w[:3].lower() == "/c:"), None)            # /c:"several words": one mark
        if not any(w.lower() == "/v" for w in options) or len(others) != (1 if literal is not None else 2):
            return None
        raw = self._bytes(others[-1])
        if raw is None:
            return None
        marks = [x.encode("latin-1", "replace") for x in ([literal] if literal is not None else others[0].split()) if x]
        return b"\n".join(x for x in raw.split(b"\n") if not any(k in x for k in marks))

    def _rec(self, path: str) -> tuple[str, ...]:
        p = self.norm(path)
        if p in (SCRIPT_PATH.lower(), "script.bat"):
            return ("the script's own file",)
        f = self.files.get(p)
        return tuple(f["recipe"]) if f else ()

    def store(self, path: str, data: str | bytes, append: bool, recipe: tuple[str, ...], how: str) -> None:
        p = self._place(path) if append else self.norm(path)
        f = self.files.get(p)
        if f is None or not append:
            f = self.files[p] = {"path": path.strip().strip('"'), "data": "" if isinstance(data, str) else b"",
                                 "recipe": recipe or (how,), "lines": 0}
        if isinstance(data, bytes):
            f["data"] = (f["data"].encode("latin-1") if isinstance(f["data"], str) else f["data"]) + data
        else:
            cur = f["data"]
            add = data + "\r\n"
            f["data"] = (cur + add) if isinstance(cur, str) else cur + add.encode("latin-1", "replace")
        f["lines"] += 1
        if len(f["data"]) > MAX_FILE:
            raise Limit("file size")
        if f["lines"] > 1 and recipe == () and how == "echo":
            f["recipe"] = (f"echo lines >> {f['path'].rsplit(chr(92), 1)[-1]}",)

    def copy(self, rest: str, w: str) -> None:
        r = re.sub(r"(?i)(^|\s)/[a-z](?=\s|$)", " ", rest)
        p = re.findall(r'"[^"]+"|[^\s"]+', r)
        if len(p) < 2:
            return
        srcs = [s.strip('"') for s in "".join(p[:-1]).split("+")] if "+" in "".join(p[:-1]) else [p[0].strip('"')]
        dst = p[-1].strip('"')
        srcs = [s for s in srcs if s]
        if len(srcs) > 1 or any(self.norm(s) not in self.files and self._beside(self.norm(s)) is not None for s in srcs):
            parts = [self._bytes(s) for s in srcs]             # pieces: joined as they are
            if any(d is None for d in parts):
                self.errors.append(f"copy: {next(s for s, d in zip(srcs, parts) if d is None)[:60]} is not among the files that came with it")
                return
            raw = b"".join(parts)                              # type: ignore[arg-type]
            if len(raw) > MAX_FILE:
                raise Limit("file size")
            data: str | bytes = raw if any(b in raw[:4096] for b in range(9)) or len(raw) > 1 << 20 else raw.decode("latin-1")
        else:
            datas = [self.read(s) for s in srcs]
            if any(d is None for d in datas):
                return
            data = "".join(datas)                   # type: ignore[arg-type]
        recipe = self._rec(srcs[0]) + ((f"copy /b {'+'.join(srcs)}",) if len(srcs) > 1 else ())
        self.files[self._place(dst)] = {"path": dst, "data": data, "recipe": recipe, "lines": 1}
        if w == "move":
            for s in srcs:
                self.files.pop(self.norm(s), None)

    def certutil(self, cmd: str, ln: int) -> None:
        low = cmd.lower()
        if "-urlcache" in low or "/urlcache" in low or "-verifyctl" in low:
            commands.launch(self.sinks, cmd, (), ln, "certutil")
            return
        m = re.search(r'(?i)[-/](decode|decodehex)\s+(?:-f\s+)?("[^"]+"|\S+)\s+("[^"]+"|\S+)', cmd)
        if not m:
            return
        src, dst = m.group(2).strip('"'), m.group(3).strip('"')
        data = self.read(src)
        if data is None:
            self.sinks.step(ln, "certutil decodes a file not in the script", Value("str", src))
            return
        try:
            if m.group(1).lower() == "decode":
                body = re.search(r"-----BEGIN[^-]*-----(.*?)-----END[^-]*-----", data, re.S)
                text = body.group(1) if body else data
                out = T.b64decode(text)
                how = "base64 (certutil -decode)"
            else:
                hexs = re.sub(r"(?m)^[0-9a-fA-F]{4,8}\s", "", data)
                out = T.hexdecode(re.sub(r"[^0-9a-fA-F]", "", hexs))
                how = "hex (certutil -decodehex)"
        except T.TransformError as exc:
            self.errors.append(f"line {ln}: certutil: {exc}")
            return
        self.files[self.norm(dst)] = {"path": dst, "data": out, "recipe": self._rec(src) + (how,), "lines": 1}

    # -- launching ---------------------------------------------------------------------------------------------
    def _launch(self, cmd: str, ln: int) -> bool:
        u = _UNK.search(cmd)
        if u:
            self.sinks.unresolved_(cmd.replace("\x01", "<").replace("\x02", ">")[:300], u.group(1),
                                   "the command it runs is built from something not in the script", ln)
            return True
        m = _SELF_READ.search(cmd)
        t = _TYPE_SELF.search(self.source)
        if m and t:            # ``type "%~f0" | powershell … $input[N..]``: the script is the file's own tail
            src = self.source if t.group(1) == "0" else _parent_text(int(t.group(1)))
            tail = "\n".join((src or "").lstrip("\ufeff").splitlines()[int(m.group(1)):])
            if tail.strip():
                commands._stage(self.sinks, tail, ("batch line", (f"its own lines from {int(m.group(1)) + 1} on (type %~f0 | powershell $input)"
                                                   if t.group(1) == "0" else f"the lines from {int(m.group(1)) + 1} on of "
                                                   f"the file %{t.group(1)} names (the sample that started it)")), "powershell", ln, ".ps1")
        if commands.launch(self.sinks, cmd, ("batch line",), ln, "batch"):
            return True
        # a file it downloaded before, run now
        for d in self.sinks.downloads:
            dest = (d.get("saved_to") or "").lower()
            if dest and dest in cmd.lower() and "runs it" not in d["use"]:
                d["use"] += f", then runs it ({cmd.strip()[:80]})"
                return True
        return False

    def _ps_stage(self, code: str, recipe: tuple[str, ...], ln: int, sink: str) -> None:
        n = len(self.sinks.stages)
        self.sinks.exec_(Value("str", code, recipe), sink, ln)
        if len(self.sinks.stages) > n:
            self.sinks.stages[-1].ext = ".ps1"

    def run_file(self, cmd: str, w: str, ln: int, launch: bool = True) -> None:
        """``wscript x.vbs`` / ``start x.exe`` / ``x.bat``: a file the script wrote is run."""
        if w in ("mshta", "rundll32", "regsvr32", "msiexec") and self._launch(cmd, ln):
            return
        for p, f in self.files.items():
            name = p.rsplit("\\", 1)[-1]
            if (len(p) > 3 and p in cmd.lower()) or (name and re.search(rf"(?i)(^|[\s\\\"]){re.escape(name)}($|[\s\"])", cmd)):
                f["run"] = cmd.strip()[:200]
                self.sinks.step(ln, f"runs {f['path']}", Value("str", cmd[:200]))
                return
        if launch:
            self._launch(cmd, ln)
        else:
            self.sinks.step(ln, self._word(cmd) or "command", Value("str", cmd[:300]))

    def finish(self) -> None:
        """What the script wrote: its files, with their recipe (a script it then runs says so)."""
        for f in self.files.values():
            d = f["data"]
            if not d or (isinstance(d, str) and len(d.strip()) < 16 and not f.get("run")):
                continue
            sink = "writes" + (f" and runs ({f['run'][:80]})" if f.get("run") else "")
            v = Value("str", d, tuple(f["recipe"])) if isinstance(d, str) else Value("bytes", d, tuple(f["recipe"]))
            self.sinks.write(v, f["path"], sink, None)


_FILTERS = {"findstr", "find", "more", "sort"}


class _Findstr:
    """A regular expression of findstr (only . * ^ $ [class] \\< \\> and \\x), matched in a time that grows with the line and never
    with the ways of matching it: ``.*.*.*x`` over a long line would not end with an ordinary one."""

    def __init__(self, p: str, flags: set[str]) -> None:
        self.atoms: list[tuple[Any, bool]] = []                # (what a letter must be, repeated)
        i = 0
        self.start = "b" in flags or "x" in flags
        self.end = "e" in flags or "x" in flags
        fold = re.I if "i" in flags else 0
        if p[:1] == "^":
            self.start, i = True, 1
        while i < len(p) and len(self.atoms) < 200:
            c = p[i]
            i += 1
            if c == "$" and i == len(p):
                self.end = True
                break
            if c == "\\" and i < len(p):
                c, i = p[i], i + 1
                if c in "<>":                                   # the edge of a word: not looked at
                    continue
                rx = re.escape(c)
            elif c == "[" and (close := p.find("]", i + 1)) > 0:
                rx = "[" + p[i:close].replace("\\", "\\\\").replace("[", "\\[") + "]"
                i = close + 1
            else:
                rx = "." if c == "." else re.escape(c)
            star = p[i:i + 1] == "*"
            i += star
            if not (star and self.atoms and self.atoms[-1][1] and self.atoms[-1][0].pattern == rx):
                self.atoms.append((re.compile(rx, fold), star))
        self.first = None if sum(s for _, s in self.atoms) > 1 else re.compile(
            ("^" if self.start else "") + "".join(a.pattern + ("*" if s else "") for a, s in self.atoms) + ("$" if self.end else ""), fold)

    def search(self, line: str) -> bool:
        if self.first is not None:
            return bool(self.first.search(line))
        last = len(self.atoms)

        def reach(k: int) -> int:                               # past the ones that may be absent
            bits = 1 << k
            while k < last and self.atoms[k][1]:
                k += 1
                bits |= 1 << k
            return bits
        ahead = [reach(k) for k in range(last + 1)]
        now = ahead[0]
        if now >> last & 1 and (not self.end or not line):
            return True
        for c in line[:8191]:                                   # findstr cuts a line there
            after = 0
            for k in range(last):
                if now >> k & 1 and self.atoms[k][0].match(c):
                    after |= ahead[k] if self.atoms[k][1] else ahead[k + 1]
            now = after if self.start else after | ahead[0]
            if now >> last & 1 and not self.end:
                return True
        return bool(now >> last & 1)


def _after(line: str, delims: str, n: int) -> str:
    """The rest of a line after its first ``n`` tokens, with its separators as they are (``tokens=1*``)."""
    i = 0
    for k in range(n + 1):
        while i < len(line) and line[i] in delims:
            i += 1
        if k == n:
            break
        while i < len(line) and line[i] not in delims:
            i += 1
    return line[i:]


# the batch pipes itself into PowerShell, which runs the lines from N on (a PowerShell script appended to the .bat)
_SELF_READ = re.compile(r"\$input\b[^\n]{0,200}?\[\s*(\d{1,6})\s*\.\.", re.I)
_TYPE_SELF = re.compile(r"\btype\s+\"?%~?(?:f|dpnx)?([0-9])\"?\s*\|", re.I)   # its own file (%0) or an argument's


def _parent_text(k: int) -> str | None:
    """The text of the file argument %k names, when the batch is analysed as a stage (resolve.argv)."""
    from . import argv
    parents = argv.PARENTS.get()
    return parents[k - 1][1] if 0 < k <= len(parents) else None


def resolve(code: str, location: str = "batch") -> Sinks:
    """Evaluate a batch script statically; what it writes and launches, downloads and unresolved calls."""
    s = Sinks("batch")
    it = Interp(s, code.lstrip("\ufeff"))
    try:
        it.load(code.lstrip("\ufeff"))
        it.run()
    except (Limit, _Exit):
        it.finish()
    except RecursionError:
        it.errors.append("recursion")
    s.errors = it.errors  # type: ignore[attr-defined]
    s.stats = {"steps": it.steps, "seconds": round(time.monotonic() - it.t0, 2)}  # type: ignore[attr-defined]
    return s
