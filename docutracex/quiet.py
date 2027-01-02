"""Silence harmless third-party noise in tool output.

- oletools.olevba loads XLMMacroDeobfuscator when an older installation still
  has it: it prints a notice about Microsoft Excel and repeats the work of the
  app's own reader, so it is kept from loading (olevba goes on without it).
- Recent pyparsing versions emit deprecation warnings for the API oletools uses.
"""

from __future__ import annotations

import sys
import warnings

# Deprecation notices from libraries (e.g. pyparsing via oletools) are not results.
WARNINGS_FILTER = "ignore::DeprecationWarning"


def silence() -> None:
    """Call before importing oletools.olevba."""
    warnings.filterwarnings("ignore", category=DeprecationWarning)
    warnings.filterwarnings("ignore", message=r".*deprecated - use .*")
    # gmzpt
    sys.modules.setdefault("XLMMacroDeobfuscator", None)  # type: ignore[arg-type]  # "not installed" for whoever imports it


# Run a Python tool with the same silencing:
#   python -c CLI_WRAPPER oletools.olevba --decode file      (a module)
#   python -c CLI_WRAPPER --script path/to/tool.py args...   (a script file)
CLI_WRAPPER = (
    "import sys, runpy; from docutracex.quiet import silence; silence(); "
    "target = sys.argv.pop(1)\n"
    "if target == '--script':\n"
    "    path = sys.argv.pop(1); sys.argv[0] = path; runpy.run_path(path, run_name='__main__')\n"
    "else:\n"
    "    runpy.run_module(target, run_name='__main__', alter_sys=True)\n"
)


def python_tool_cmd(target: str, args: list[str], script: bool = False) -> list[str]:
    """Command running a Python tool (module name, or script path when
    ``script``) on the current interpreter, silenced."""
    head = [sys.executable, "-c", CLI_WRAPPER]
    return head + (["--script", target] if script else [target]) + list(args)
