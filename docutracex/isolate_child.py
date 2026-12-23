"""What a Python process in the analysis container needs before anything else (docutracex/isolation.py). Standard library only.

Importing ``docutracex`` runs it when the process is in a container, so the helpers that are processes of their own have it too.
"""

from __future__ import annotations

import itertools
import os
import tempfile

_done = False


def enter() -> None:
    """Its temporary folder, private folders it can open itself, and pipes under a name it may create."""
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
    import multiprocessing.connection as mc
    n, old = itertools.count(), mc.arbitrary_address
    mc.arbitrary_address = lambda family: (rf"\\.\pipe\LOCAL\dtx-{os.getpid()}-{next(n)}-{os.urandom(6).hex()}"  # type: ignore[assignment]
                                           if family == "AF_PIPE" else old(family))
