"""What a Python process in the analysis container needs before anything else (docutracex/isolation.py). Standard library only.

Importing ``docutracex`` runs it when the process is in a container, so the helpers that are processes of their own have it too.
"""

from __future__ import annotations

import contextlib
import itertools
import os
import subprocess
import tempfile

_done = False


def enter() -> None:
    """Its temporary folder, private folders it can open itself, pipes under a name it may create, and no ``nul``."""
    global _done
    tmp = os.environ.get("DOCUTRACEX_ISOLATED_TMP")
    if _done or not tmp or not os.environ.get("DOCUTRACEX_ISOLATED"):
        return
    _done = True
    os.environ["TEMP"] = os.environ["TMP"] = tmp
    tempfile.tempdir = tmp
    if os.name != "nt":
        return
    # mode 0o700 (tempfile.mkdtemp) is, on Windows, "only this user": and the container is not the user. The temporary
    # folder is already private to the container, and what is made in it takes the same permissions.
    mkdir = os.mkdir
    os.mkdir = lambda path, mode=0o777, **kw: mkdir(path, 0o777 if mode == 0o700 else mode, **kw)  # type: ignore[assignment]
    # Windows does not let a container open "nul": an empty file of its own in its place, that goes when it is closed
    n = itertools.count()

    def devnull(self):  # noqa: ANN001, ANN202
        if not hasattr(self, "_devnull"):
            self._devnull = os.open(os.path.join(tmp, f"nul-{os.getpid()}-{next(n)}"),
                                    os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_BINARY | os.O_TEMPORARY | os.O_NOINHERIT)  # type: ignore[attr-defined]
        return self._devnull
    subprocess.Popen._get_devnull = devnull  # type: ignore[attr-defined]
    os.devnull = os.path.join(tmp, "nul.txt")
    with contextlib.suppress(OSError), open(os.devnull, "a"):
        pass
    import multiprocessing.connection as mc
    old = mc.arbitrary_address
    mc.arbitrary_address = lambda family: (rf"\\.\pipe\LOCAL\dtx-{os.getpid()}-{next(n)}-{os.urandom(6).hex()}"  # type: ignore[assignment]
                                           if family == "AF_PIPE" else old(family))


def asyncio_pipes() -> None:
    """The same for asyncio's pipes (Playwright): before it starts a process."""
    if os.name != "nt" or not os.environ.get("DOCUTRACEX_ISOLATED"):
        return
    import _winapi
    import asyncio.windows_utils as wu

    class Winapi:
        """``_winapi`` with the pipes under the name a container may use."""

        def __getattr__(self, name: str):  # noqa: ANN204
            f = getattr(_winapi, name)
            if name not in ("CreateNamedPipe", "CreateFile"):
                return f
            return lambda path, *a: f(path.replace("\\\\.\\pipe\\python", "\\\\.\\pipe\\LOCAL\\python"), *a)
    wu._winapi = Winapi()  # type: ignore[attr-defined]
