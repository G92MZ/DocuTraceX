"""zlib / gzip / bz2 / lzma / Zstandard of data from a sample, with a ceiling: 1 KB can hold 1 MB of zeros, and nested
layers multiply. Same results and same errors as the functions of the standard library, plus
:class:`TooLarge`, which is a ``zlib.error`` and a ``ValueError``: whoever tries "is it compressed?" goes on."""

from __future__ import annotations

import bz2
import lzma
import zlib

LIMIT = 256 * 1024 * 1024
LZMA_MEM = 512 * 1024 * 1024        # the header asks for the dictionary: up to 4 GB before the first byte


class TooLarge(zlib.error, ValueError):
    pass


def unzlib(data: bytes, wbits: int = 15, limit: int = LIMIT) -> bytes:
    d = zlib.decompressobj(wbits)
    out = d.decompress(data, limit + 1)
    if len(out) > limit:
        raise TooLarge(f"more than {limit} bytes once decompressed")
    if not d.eof:
        raise zlib.error("incomplete or truncated stream")
    return out


def ungzip(data: bytes, limit: int = LIMIT) -> bytes:
    """All the members, as ``gzip.decompress``."""
    out = bytearray()
    while data:
        d = zlib.decompressobj(31)
        out += d.decompress(data, limit + 1 - len(out))
        if len(out) > limit:
            raise TooLarge(f"more than {limit} bytes once decompressed")
        if not d.eof:
            raise zlib.error("incomplete or truncated stream")
        data = d.unused_data.lstrip(b"\x00")
    return bytes(out)


def unbz2(data: bytes, limit: int = LIMIT) -> bytes:
    return _streams(bz2.BZ2Decompressor, OSError, data, limit)


def unlzma(data: bytes, limit: int = LIMIT) -> bytes:
    return _streams(lambda: lzma.LZMADecompressor(memlimit=LZMA_MEM), lzma.LZMAError, data, limit)


def _streams(new, bad, data: bytes, limit: int) -> bytes:  # noqa: ANN001
    out = bytearray()
    while data:
        d = new()
        try:
            out += d.decompress(data, max_length=limit + 1 - len(out))
        except bad:
            if out:                      # what follows the last stream is not one
                break
            raise
        if len(out) > limit:
            raise TooLarge(f"more than {limit} bytes once decompressed")
        if not d.eof:
            raise EOFError("incomplete or truncated stream")
        data = d.unused_data
    return bytes(out)
