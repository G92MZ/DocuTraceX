"""py2exe and cx_Freeze: where the Python of a frozen program is.

- **py2exe** keeps the program's code in a resource named ``PYTHONSCRIPT``: a header
  (``struct "iiii"``: magic 0x78563412, optimize, unbuffered, size of the code), the path of the library archive
  (zero-terminated; empty when it is appended to the executable) and ``marshal.dumps([boot, script, …])``. The
  library (``library.zip``, with the bundled modules as .pyc) is appended to the executable or next to it. The
  Python version is the ``pythonXY.dll`` it imports.
- **cx_Freeze** leaves a small launcher next to ``lib/library.zip``, whose ``<name>__main__.pyc`` is the program
  (``__startup__.pyc`` picks it).

Read only: nothing is unmarshalled here (the code belongs to another Python version); the bytes go to a Python of
their version (Dynamic) as they are.
"""

from __future__ import annotations

import io
import re
import struct
import zipfile
from typing import Any

MAGIC = 0x78563412
_PYDLL = re.compile(rb"(?i)python(\d)(\d{1,2})\.dll")


def _resource(data: bytes, wanted: str = "PYTHONSCRIPT") -> bytes | None:
    """The resource named ``wanted`` (as its type, as py2exe writes it, or as its name)."""
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]])
    except Exception:  # noqa: BLE001 - not a PE pefile reads
        return None
    root = getattr(pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for t in getattr(root, "entries", []) or []:
        tname = str(t.name) if t.name is not None else ""
        for n in getattr(getattr(t, "directory", None), "entries", []) or []:
            nname = str(n.name) if n.name is not None else ""
            if wanted not in (tname.upper(), nname.upper()):
                continue
            for lang in getattr(getattr(n, "directory", None), "entries", []) or []:
                d = lang.data.struct
                return pe.get_data(d.OffsetToData, d.Size)
    return None


def version(data: bytes) -> str:
    m = _PYDLL.search(data)
    return f"{m.group(1).decode()}.{m.group(2).decode()}" if m else ""


def appended_zip(data: bytes) -> bytes:
    """A ZIP appended to the executable (py2exe's library with bundle_files), or b""."""
    end = data.rfind(b"PK\x05\x06")
    if end < 0 or end + 22 > len(data):
        return b""
    cd_size, cd_off = struct.unpack_from("<II", data, end + 12)
    start = end - cd_size - cd_off
    if start < 0 or data[start:start + 4] != b"PK\x03\x04":
        return b""
    blob = data[start:]
    try:
        zipfile.ZipFile(io.BytesIO(blob)).namelist()
    except zipfile.BadZipFile:
        return b""
    return blob


def py2exe(data: bytes) -> dict[str, Any] | None:
    """{version, zippath, code (the marshalled list), library (appended zip or b"")}, or None."""
    blob = _resource(data)
    if not blob or len(blob) < 17:
        return None
    magic, optimize, _unbuf, size = struct.unpack_from("<iiii", blob)
    if magic & 0xFFFFFFFF != MAGIC:
        return None
    zend = blob.find(b"\0", 16)
    if zend < 0:
        return None
    code = blob[zend + 1:zend + 1 + size] if 0 < size <= len(blob) - zend - 1 else blob[zend + 1:]
    return {"version": version(data), "zippath": blob[16:zend].decode("latin-1", "replace"), "optimize": optimize,
            "code": code, "library": appended_zip(data)}


def cx_freeze_main(library: bytes) -> dict[str, Any] | None:
    """{module, version} of the program in a cx_Freeze library.zip, or None."""
    from .python import _pyc_version
    try:
        z = zipfile.ZipFile(io.BytesIO(library))
        names = z.namelist()
    except zipfile.BadZipFile:
        return None
    mains = [n for n in names if n.endswith("__main__.pyc") and "/" not in n]
    if not mains or not any(n in names for n in ("__startup__.pyc", "BUILD_CONSTANTS.pyc")) and len(mains) != 1:
        return None
    main = sorted(mains, key=lambda n: (n == "__main__.pyc", n))[0]
    return {"module": main[:-4], "version": _pyc_version(z.read(main)) or ""}
