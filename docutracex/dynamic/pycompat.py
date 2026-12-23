"""What a Python script imports and the sandbox does not have (sent with winmock.py, never imported by the app).

A stolen-data script or a loader is rarely only the standard library: it asks the network for its next step, decrypts
with ``Crypto`` / ``cryptography``, looks at the machine with ``psutil``, takes a picture of the screen… Those modules are
native code of Windows or simply not installed here, and the script would stop at its first ``import``. Here:

- the **ciphers are real** (pure Python): what the script decrypts is what it would decrypt on the victim's machine;
- the **network answers "200, empty"** (an address service answers a documentation address): every request, with its
  body, and everything sent through a socket, a mail or an FTP session is recorded; nothing leaves;
- commands that ask about the machine (``whoami``, ``wmic``, ``tasklist``…) get an ordinary computer's answer;
- **any other missing module** is a stand-in that accepts everything: its calls are recorded, not done.

Runs on CPython 3.8 to 3.14.
"""

from __future__ import annotations

import hashlib
import hmac as _hmac
import os
import re
import struct
import sys
import types

IP = "203.0.113.25"
_IP_SITE = re.compile(r"(?i)ipify|ipinfo|ip-?api|icanhazip|checkip|ifconfig|myip|ident\.me|ipecho|wtfismyip|geoip|ipwho|freegeo|iplogger|get-?ip")
_IP_JSON = ('{"ip": "%s", "query": "%s", "status": "success", "country": "Spain", "countryCode": "ES", "country_name": "Spain", '
            '"country_code": "ES", "region": "Madrid", "regionName": "Madrid", "city": "Madrid", "zip": "28001", "postal": "28001", '
            '"loc": "40.4,-3.7", "lat": 40.4, "lon": -3.7, "latitude": 40.4, "longitude": -3.7, "timezone": "Europe/Madrid", '
            '"isp": "Example ISP", "org": "Example ISP", "as": "AS64500 Example ISP", "hosting": false, "proxy": false}') % (IP, IP)


def web_body(url: str) -> bytes:
    if _IP_SITE.search(url):
        return _IP_JSON.encode() if re.search(r"(?i)json|ipinfo|ip-?api|geoip|ipwho|freegeo", url) else IP.encode()
    return b""


# --------------------------------------------------------------------------- commands that look at the machine
_OUT = (
    (r"\bwhoami\b", "desktop-pc\\user\r\n"), (r"\bhostname\b", "DESKTOP-PC\r\n"),
    (r"csproduct.*uuid|uuid.*csproduct", "UUID                                  \r\n4C4C4544-0044-4A10-8052-B5C04F4E3532  \r\n\r\n"),
    (r"wmic.*bios", "SerialNumber  \r\nB5DJ4N2       \r\n\r\n"), (r"wmic.*diskdrive", "Model                 SerialNumber  \r\nSamsung SSD 980 500GB  S64DNF0R123456  \r\n\r\n"),
    (r"wmic.*computersystem", "Manufacturer  Model\r\nDell Inc.     OptiPlex 7090\r\n\r\n"), (r"wmic.*(?:os|operatingsystem)\b", "Caption                   \r\nMicrosoft Windows 10 Pro  \r\n\r\n"),
    (r"wmic.*cpu", "Name                                      \r\nIntel(R) Core(TM) i7-10700 CPU @ 2.90GHz  \r\n\r\n"),
    (r"wmic.*(?:videocontroller|path win32_video)", "Name                     \r\nNVIDIA GeForce GTX 1650  \r\n\r\n"),
    (r"wmic.*(?:antivirus|securitycenter)", "displayName       \r\nWindows Defender  \r\n\r\n"), (r"wmic.*logicaldisk", "Caption  \r\nC:       \r\n\r\n"),
    (r"\bsysteminfo\b", "\r\nHost Name:                 DESKTOP-PC\r\nOS Name:                   Microsoft Windows 10 Pro\r\nOS Version:                10.0.19045 N/A Build 19045\r\n"
     "System Manufacturer:       Dell Inc.\r\nSystem Model:              OptiPlex 7090\r\nSystem Type:               x64-based PC\r\nTotal Physical Memory:     16,185 MB\r\nDomain:                    WORKGROUP\r\n"),
    (r"\btasklist\b", "\r\nImage Name                     PID Session Name        Session#    Mem Usage\r\n========================= ======== ================ =========== ============\r\n"
     "System                           4 Services                   0        148 K\r\nexplorer.exe                  4312 Console                    1    142,816 K\r\nchrome.exe                    7120 Console                    1    210,332 K\r\n"),
    (r"\bipconfig\b", "\r\nWindows IP Configuration\r\n\r\nEthernet adapter Ethernet:\r\n\r\n   IPv4 Address. . . . . . . . . . . : 192.168.1.50\r\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\r\n   Default Gateway . . . . . . . . . : 192.168.1.1\r\n"),
    (r"\bgetmac\b", "\r\nPhysical Address    Transport Name\r\n=================== ==========================================================\r\n00-1A-2B-3C-4D-5E   \\Device\\Tcpip_{8C1D}\r\n"),
    (r"wlan show profiles?\s*$", "\r\nProfiles on interface Wi-Fi:\r\n\r\n    All User Profile     : CASA\r\n"), (r"wlan show profile", "\r\n    SSID name              : \"CASA\"\r\n    Key Content            : ejemplo\r\n"),
    (r"^\s*(?:cmd(?:\.exe)?\s+/c\s+)?ver\s*$", "\r\nMicrosoft Windows [Version 10.0.19045.3803]\r\n"), (r"\becho %(\w+)%", None),
)


def command_output(line: str, env: dict) -> str:
    for rx, text in _OUT:
        m = re.search(rx, line, re.IGNORECASE)
        if m:
            return text if text is not None else env.get(m.group(1).upper(), "") + "\r\n"
    return ""


# --------------------------------------------------------------------------- ciphers, in pure Python
def _tables():
    p = q = 1
    sbox = [0] * 256
    while True:
        p = (p ^ (p << 1) ^ (0x1B if p & 0x80 else 0)) & 0xFF
        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        x = q ^ (q << 1 | q >> 7) ^ (q << 2 | q >> 6) ^ (q << 3 | q >> 5) ^ (q << 4 | q >> 4)
        sbox[p] = (x ^ 0x63) & 0xFF
        if p == 1:
            break
    sbox[0] = 0x63
    inv = [0] * 256
    for i, v in enumerate(sbox):
        inv[v] = i

    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = (a << 1) ^ (0x11B if a & 0x80 else 0)
            b >>= 1
        return r
    enc, dec = [], []
    e0 = [mul(s, 2) << 24 | s << 16 | s << 8 | mul(s, 3) for s in sbox]
    d0 = [mul(s, 14) << 24 | mul(s, 9) << 16 | mul(s, 13) << 8 | mul(s, 11) for s in inv]
    for n in range(4):
        enc.append([(v >> 8 * n | v << (32 - 8 * n)) & 0xFFFFFFFF for v in e0])
        dec.append([(v >> 8 * n | v << (32 - 8 * n)) & 0xFFFFFFFF for v in d0])
    return sbox, inv, enc, dec


_T: list = []


class Aes:
    """The block cipher: many blocks at a time (ECB); the modes are built on it."""

    def __init__(self, key: bytes) -> None:
        if not _T:
            _T.extend(_tables())
        key = bytes(key)
        if len(key) not in (16, 24, 32):
            raise ValueError(f"Incorrect AES key length ({len(key)} bytes)")
        s, _i, _e, dec = _T
        nk = len(key) // 4
        self.rounds = nk + 6
        w = list(struct.unpack(f">{nk}I", key))
        rcon = 1
        for i in range(nk, 4 * (self.rounds + 1)):
            t = w[i - 1]
            if i % nk == 0:
                t = (t << 8 | t >> 24) & 0xFFFFFFFF
                t = s[t >> 24] << 24 | s[t >> 16 & 255] << 16 | s[t >> 8 & 255] << 8 | s[t & 255]
                t ^= rcon << 24
                rcon = (rcon << 1) ^ (0x11B if rcon & 0x80 else 0)
            elif nk > 6 and i % nk == 4:
                t = s[t >> 24] << 24 | s[t >> 16 & 255] << 16 | s[t >> 8 & 255] << 8 | s[t & 255]
            w.append(w[i - nk] ^ t)
        self.ek = w
        d = []
        for r in range(self.rounds, -1, -1):
            for x in w[4 * r:4 * r + 4]:
                d.append(x if r in (0, self.rounds) else dec[0][s[x >> 24]] ^ dec[1][s[x >> 16 & 255]]
                         ^ dec[2][s[x >> 8 & 255]] ^ dec[3][s[x & 255]])
        self.dk = d

    def _run(self, data: bytes, k: list, t: list, last: list, o: tuple) -> bytes:
        t0, t1, t2, t3 = t
        a1, a2, a3 = o
        n, out = self.rounds, []
        words = struct.unpack(f">{len(data) // 4}I", data)
        for b in range(0, len(words), 4):
            s = [words[b + i] ^ k[i] for i in range(4)]
            for r in range(4, 4 * n, 4):
                s = [t0[s[i] >> 24] ^ t1[s[(i + a1) & 3] >> 16 & 255] ^ t2[s[(i + a2) & 3] >> 8 & 255]
                     ^ t3[s[(i + a3) & 3] & 255] ^ k[r + i] for i in range(4)]
            out += [(last[s[i] >> 24] << 24 | last[s[(i + a1) & 3] >> 16 & 255] << 16 | last[s[(i + a2) & 3] >> 8 & 255] << 8
                     | last[s[(i + a3) & 3] & 255]) ^ k[4 * n + i] for i in range(4)]
        return struct.pack(f">{len(out)}I", *out)

    def enc(self, data: bytes) -> bytes:
        return self._run(data, self.ek, _T[2], _T[0], (1, 2, 3))

    def dec(self, data: bytes) -> bytes:
        return self._run(data, self.dk, _T[3], _T[1], (3, 2, 1))


def _xor(a: bytes, b: bytes) -> bytes:
    n = min(len(a), len(b))
    return (int.from_bytes(a[:n], "big") ^ int.from_bytes(b[:n], "big")).to_bytes(n, "big")


def _whole(data: bytes) -> bytes:
    if len(data) % 16:
        raise ValueError("Data must be aligned to block boundary in ECB / CBC mode")
    return bytes(data)


def cbc_dec(aes: Aes, iv: bytes, data: bytes) -> bytes:
    data = _whole(data)
    return _xor(aes.dec(data), bytes(iv) + data[:-16]) if data else b""


def cbc_enc(aes: Aes, iv: bytes, data: bytes) -> bytes:
    out, prev, data = [], bytes(iv), _whole(data)
    for i in range(0, len(data), 16):
        prev = aes.enc(_xor(data[i:i + 16], prev))
        out.append(prev)
    return b"".join(out)


class _Stream:
    """A key stream kept between calls (CTR, OFB, CFB)."""

    def __init__(self, aes, mode, start, seg=1):
        self.aes, self.mode, self.left, self.seg = aes, mode, b"", seg
        self.n = int.from_bytes(start, "big") if mode == "ctr" else bytes(start)

    def run(self, data: bytes, decrypt: bool) -> bytes:
        data = bytes(data)
        if self.mode == "ctr":
            need = len(data) - len(self.left)
            if need > 0:
                blocks = (need + 15) // 16
                self.left += self.aes.enc(b"".join(((self.n + i) & ((1 << 128) - 1)).to_bytes(16, "big") for i in range(blocks)))
                self.n += blocks
            out, self.left = _xor(data, self.left), self.left[len(data):]
            return out
        if self.mode == "ofb":
            while len(self.left) < len(data):
                self.n = self.aes.enc(self.n)
                self.left += self.n
            out, self.left = _xor(data, self.left), self.left[len(data):]
            return out
        out = []                                             # CFB
        for i in range(0, len(data), self.seg):
            piece = data[i:i + self.seg]
            got = _xor(piece, self.aes.enc(self.n))
            out.append(got)
            self.n = (self.n + (piece if decrypt else got))[-16:]
        return b"".join(out)


def _ghash(h: bytes, data: bytes) -> int:
    hh, y = int.from_bytes(h, "big"), 0
    for i in range(0, len(data), 16):
        y ^= int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big")
        z, v = 0, hh
        for b in range(127, -1, -1):
            if y >> b & 1:
                z ^= v
            v = v >> 1 ^ (0xE1 << 120 if v & 1 else 0)
        y = z
    return y


def _pad16(b: bytes) -> bytes:
    return b + b"\0" * (-len(b) % 16)


def gcm(key: bytes, nonce: bytes, data: bytes, aad: bytes, decrypt: bool) -> tuple[bytes, bytes]:
    aes = Aes(key)
    h = aes.enc(b"\0" * 16)
    j0 = nonce + b"\0\0\0\1" if len(nonce) == 12 else _ghash(h, _pad16(nonce) + struct.pack(">QQ", 0, 8 * len(nonce))).to_bytes(16, "big")
    out = _Stream(aes, "ctr", ((int.from_bytes(j0, "big") + 1) & ((1 << 128) - 1)).to_bytes(16, "big")).run(data, decrypt)
    ct = data if decrypt else out
    if len(ct) > 256 * 1024:                                 # too slow here, and it changes nothing of what is seen
        return out, b""
    s = _ghash(h, _pad16(aad) + _pad16(ct) + struct.pack(">QQ", 8 * len(aad), 8 * len(ct)))
    return out, (s ^ int.from_bytes(aes.enc(j0), "big")).to_bytes(16, "big")


def rc4(key: bytes):
    s, j = list(range(256)), 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    st = [0, 0]

    def run(data: bytes) -> bytes:
        i, j = st
        out = bytearray()
        for b in data:
            i = (i + 1) & 255
            j = (j + s[i]) & 255
            s[i], s[j] = s[j], s[i]
            out.append(b ^ s[(s[i] + s[j]) & 255])
        st[:] = i, j
        return bytes(out)
    return run


def chacha20(key: bytes, nonce: bytes, counter: int = 0):
    """12- or 8-byte nonce (24: XChaCha20)."""
    def core(k, n4, rounds_only=False):
        st = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574, *struct.unpack("<8I", k), *n4]
        x = list(st)

        def q(a, b, c, d):
            for r, (i, j, l) in zip((16, 12, 8, 7), ((a, b, d), (c, d, b), (a, b, d), (c, d, b))):
                x[i] = (x[i] + x[j]) & 0xFFFFFFFF
                v = x[l] ^ x[i]
                x[l] = (v << r | v >> (32 - r)) & 0xFFFFFFFF
        for _ in range(10):
            for t in ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15), (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14)):
                q(*t)
        if rounds_only:
            return struct.pack("<8I", *x[:4], *x[12:])
        return struct.pack("<16I", *[(a + b) & 0xFFFFFFFF for a, b in zip(x, st)])
    if len(nonce) == 24:
        key, nonce = core(key, struct.unpack("<4I", nonce[:16]), True), b"\0" * 4 + nonce[16:]
    st = {"n": counter, "left": b""}

    def run(data: bytes) -> bytes:
        while len(st["left"]) < len(data):
            c = st["n"]
            n4 = (c & 0xFFFFFFFF, c >> 32 & 0xFFFFFFFF, *struct.unpack("<2I", nonce)) if len(nonce) == 8 else (c & 0xFFFFFFFF, *struct.unpack("<3I", nonce))
            st["left"] += core(key, n4)
            st["n"] += 1
        out, st["left"] = _xor(data, st["left"]), st["left"][len(data):]
        return out
    return run


def pad(data: bytes, block: int = 16, style: str = "pkcs7") -> bytes:
    n = block - len(data) % block
    return bytes(data) + (bytes([n]) * n if style == "pkcs7" else b"\0" * (n - 1) + bytes([n]) if style == "x923" else b"\x80" + b"\0" * (n - 1))


def unpad(data: bytes, block: int = 16, style: str = "pkcs7") -> bytes:
    if not data or len(data) % block:
        raise ValueError("Input data is not padded")
    if style == "iso7816":
        return bytes(data).rstrip(b"\0")[:-1]
    n = data[-1]
    if n < 1 or n > min(block, len(data)) or (style == "pkcs7" and data[-n:] != bytes([n]) * n):
        raise ValueError("Padding is incorrect.")
    return bytes(data[:-n])


def _mod(name: str, **kw) -> types.ModuleType:
    m = types.ModuleType(name)
    m.__dict__.update(kw)
    m.__path__ = []
    sys.modules[name] = m
    if "." in name:
        parent, _, leaf = name.rpartition(".")
        if parent in sys.modules:
            setattr(sys.modules[parent], leaf, m)
    return m


def crypto_modules(note) -> None:
    """``Crypto`` / ``Cryptodome`` (pycryptodome) and ``cryptography``, with the ciphers above. ``note(name, args)``
    records each cipher made: the key is worth knowing."""
    rnd = os.urandom
    M = {"ECB": 1, "CBC": 2, "CFB": 3, "OFB": 5, "CTR": 6, "EAX": 9, "GCM": 11}

    class AesObj:
        block_size = 16

        def __init__(self, key, mode=1, *a, **k):
            iv = k.get("iv", k.get("IV", a[0] if a else None))
            nonce = k.get("nonce", a[0] if a else None)
            self.key, self.mode, self.aad = bytes(key), mode, b""
            self.aes = Aes(self.key)
            note("AES", [{v: n for n, v in M.items()}.get(mode, mode), f"key={self.key.hex()}", f"iv={bytes(iv or nonce or b'').hex()}"])
            if mode in (2, 3, 5):
                self.iv = self.IV = bytes(iv if iv is not None else rnd(16))
            if mode in (3, 5):
                self.st = _Stream(self.aes, "cfb" if mode == 3 else "ofb", self.iv, k.get("segment_size", 8) // 8)
            if mode == 6:
                c = k.get("counter")
                if isinstance(c, dict):
                    start = c["prefix"] + c["initial_value"].to_bytes(c["counter_len"], "little" if c["little_endian"] else "big") + c["suffix"]
                else:
                    self.nonce = bytes(nonce if nonce is not None else rnd(8))
                    v = k.get("initial_value", 0)
                    start = self.nonce + (v if isinstance(v, bytes) else v.to_bytes(16 - len(self.nonce), "big"))
                self.st = _Stream(self.aes, "ctr", start)
            if mode in (9, 11):
                self.nonce = bytes(nonce if nonce is not None else rnd(16))
            if mode not in M.values():
                raise ValueError(f"DocuTraceX: AES mode {mode} is not modelled")

        def update(self, aad):
            self.aad += bytes(aad)
            return self

        def _eax(self, data, dec):
            def cmac(t, m):
                def dbl(b):
                    n = int.from_bytes(b, "big") << 1
                    return ((n & ((1 << 128) - 1)) ^ (0x87 if n >> 128 else 0)).to_bytes(16, "big")
                m = b"\0" * 15 + bytes([t]) + m
                k1 = dbl(self.aes.enc(b"\0" * 16))
                k2 = dbl(k1)
                m = m[:-16] + _xor(m[-16:], k1) if len(m) % 16 == 0 else (m[:-(len(m) % 16)] + _xor(pad(m[-(len(m) % 16):], 16, "iso"), k2))
                return cbc_enc(self.aes, b"\0" * 16, m)[-16:]
            n = cmac(0, self.nonce)
            out = _Stream(self.aes, "ctr", n).run(data, dec)
            self.tag = _xor(_xor(n, cmac(1, self.aad)), cmac(2, data if dec else out))
            return out

        def encrypt(self, data):
            return self._do(bytes(data), False)

        def decrypt(self, data):
            return self._do(bytes(data), True)

        def _do(self, d, dec):
            if self.mode == 1:
                return (self.aes.dec if dec else self.aes.enc)(_whole(d))
            if self.mode == 2:
                out = (cbc_dec if dec else cbc_enc)(self.aes, self.iv, d)
                self.iv = (d if dec else out)[-16:] or self.iv
                return out
            if self.mode == 11:
                out, self.tag = gcm(self.key, self.nonce, d, self.aad, dec)
                return out
            return self._eax(d, dec) if self.mode == 9 else self.st.run(d, dec)

        def digest(self):
            return getattr(self, "tag", b"\0" * 16)

        def encrypt_and_digest(self, d):
            return self.encrypt(d), self.digest()

        def decrypt_and_verify(self, d, tag):
            out = self.decrypt(d)
            self.verify(tag)
            return out

        def verify(self, tag):
            if self.tag and bytes(tag) != self.tag[:len(tag)]:
                raise ValueError("MAC check failed")

    class StreamObj:
        def __init__(self, run, **k):
            self.encrypt = self.decrypt = run
            self.__dict__.update(k)

    def hashmod(root, n, algo):
        class H:
            digest_size, block_size = hashlib.new(algo).digest_size, hashlib.new(algo).block_size

            def __init__(self, d=b""):
                self.h = hashlib.new(algo, d or b"")

            def update(self, d):
                self.h.update(d)
                return self

            def digest(self):
                return self.h.digest()

            def hexdigest(self):
                return self.h.hexdigest()
        _mod(f"{root}.Hash.{n}", new=lambda data=b"", **k: H(data or k.get("data") or b""), digest_size=H.digest_size, block_size=H.block_size, algo=algo,
             **{f"{n}Hash": H})
        return sys.modules[f"{root}.Hash.{n}"]

    for root in ("Crypto", "Cryptodome"):
        _mod(root, version_info=(3, 20, 0), __version__="3.20.0")
        _mod(f"{root}.Cipher")
        _mod(f"{root}.Cipher.AES", new=AesObj, block_size=16, key_size=(16, 24, 32), **{f"MODE_{n}": v for n, v in M.items()})
        _mod(f"{root}.Cipher.ARC4", new=lambda key, *a, **k: (note("ARC4", [f"key={bytes(key).hex()}"]), StreamObj(rc4(bytes(key))))[1])

        def cc20(key, nonce=None, **k):
            nonce = bytes(nonce if nonce is not None else rnd(8))
            note("ChaCha20", [f"key={bytes(key).hex()}", f"nonce={nonce.hex()}"])
            return StreamObj(chacha20(bytes(key), nonce), nonce=nonce)
        _mod(f"{root}.Cipher.ChaCha20", new=cc20)
        _mod(f"{root}.Cipher.XOR", new=lambda key: StreamObj(lambda d: bytes(b ^ key[i % len(key)] for i, b in enumerate(d))))
        _mod(f"{root}.Util")
        _mod(f"{root}.Util.Padding", pad=pad, unpad=unpad)
        _mod(f"{root}.Util.Counter", new=lambda nbits, prefix=b"", suffix=b"", initial_value=1, little_endian=False, **k: {
            "counter_len": nbits // 8, "prefix": prefix, "suffix": suffix, "initial_value": initial_value, "little_endian": little_endian})
        _mod(f"{root}.Util.number", long_to_bytes=lambda n, b=0: n.to_bytes(max(b, (n.bit_length() + 7) // 8, 1), "big"), bytes_to_long=lambda b: int.from_bytes(b, "big"))
        _mod(f"{root}.Util.strxor", strxor=_xor)
        _mod(f"{root}.Random", get_random_bytes=rnd, new=lambda: types.SimpleNamespace(read=rnd))
        _mod(f"{root}.Hash")
        hs = {n: hashmod(root, n, a) for n, a in {"MD5": "md5", "SHA1": "sha1", "SHA": "sha1", "SHA224": "sha224", "SHA256": "sha256", "SHA384": "sha384",
                                                  "SHA512": "sha512", "SHA3_256": "sha3_256"}.items()}
        _mod(f"{root}.Hash.HMAC", new=lambda key, msg=b"", digestmod=None: _hmac.new(key, msg, getattr(digestmod, "algo", "md5")))
        _mod(f"{root}.Protocol")

        def pbkdf2(pw, salt, dkLen=16, count=1000, prf=None, hmac_hash_module=None):
            pw = pw.encode() if isinstance(pw, str) else pw
            algo = getattr(hmac_hash_module, "algo", None)
            if algo is None and prf is not None:                # a function: which hash it uses is in its length
                algo = {16: "md5", 20: "sha1", 32: "sha256", 48: "sha384", 64: "sha512"}.get(len(prf(b"k", b"m")), "sha1")
            return hashlib.pbkdf2_hmac(algo or "sha1", pw, salt, count, dkLen)
        _mod(f"{root}.Protocol.KDF", PBKDF2=pbkdf2, scrypt=lambda pw, salt, key_len, N, r, p, num_keys=1: hashlib.scrypt(
            pw.encode() if isinstance(pw, str) else pw, salt=salt, n=N, r=r, p=p, dklen=key_len, maxmem=1 << 30))
        del hs

    # -- cryptography
    c = "cryptography"
    _mod(c, __version__="42.0.0")
    _mod(f"{c}.exceptions", InvalidTag=type("InvalidTag", (Exception,), {}), InvalidSignature=type("InvalidSignature", (Exception,), {}))
    _mod(f"{c}.hazmat")
    _mod(f"{c}.hazmat.backends", default_backend=lambda: None)
    _mod(f"{c}.hazmat.primitives")

    class _Hash:
        def __init__(self, algo, backend=None):
            self.h = hashlib.new(algo.name)

        def update(self, d):
            self.h.update(d)

        def finalize(self):
            return self.h.digest()
    _mod(f"{c}.hazmat.primitives.hashes", Hash=_Hash, **{n: type(n, (), {"name": n.lower(), "digest_size": hashlib.new(n.lower()).digest_size})
                                                        for n in ("MD5", "SHA1", "SHA224", "SHA256", "SHA384", "SHA512")})

    def ctx(update, finalize=lambda: b"", **k):
        return types.SimpleNamespace(update=update, finalize=finalize, authenticate_additional_data=lambda d: None, **k)

    class _Pad:
        style = "pkcs7"

        def __init__(self, bits):
            self.n = bits // 8

        def padder(self):
            b = bytearray()
            return ctx(lambda d: (b.extend(d), b"")[1], lambda: pad(bytes(b), self.n, self.style))

        def unpadder(self):
            b = bytearray()
            return ctx(lambda d: (b.extend(d), b"")[1], lambda: unpad(bytes(b), self.n, self.style))
    _mod(f"{c}.hazmat.primitives.padding", PKCS7=_Pad, ANSIX923=type("ANSIX923", (_Pad,), {"style": "x923"}))
    _mod(f"{c}.hazmat.primitives.ciphers")

    def simple(name, *fields):
        def init(self, *a, **k):
            self.__dict__.update(zip(fields, map(bytes, a)), **k)
        return type(name, (), {"__init__": init, "name": name, "block_size": 128})
    alg = {n: simple(n, *f) for n, f in {"AES": ("key",), "AES128": ("key",), "AES256": ("key",), "ARC4": ("key",), "ChaCha20": ("key", "nonce")}.items()}
    modes = {n: simple(n, *f) for n, f in {"CBC": ("iv",), "CTR": ("iv",), "OFB": ("iv",), "CFB": ("iv",), "CFB8": ("iv",), "ECB": (), "GCM": ("iv", "tag")}.items()}
    _mod(f"{c}.hazmat.primitives.ciphers.algorithms", **alg)
    _mod(f"{c}.hazmat.primitives.ciphers.modes", **modes)

    class Cipher:
        def __init__(self, algorithm, mode=None, backend=None):
            self.a, self.m = algorithm, mode
            note(algorithm.name, [getattr(mode, "name", ""), f"key={algorithm.key.hex()}", f"iv={getattr(mode, 'iv', b'').hex()}"])

        def _make(self, dec):
            a, m = self.a, self.m
            if a.name == "ARC4":
                return ctx(rc4(a.key))
            if a.name == "ChaCha20":
                return ctx(chacha20(a.key, a.nonce[4:], int.from_bytes(a.nonce[:4], "little")))
            if m.name == "GCM":
                b, st = bytearray(), {}

                def up(d):
                    b.extend(d)
                    return b""

                def fin():
                    out, st["tag"] = gcm(a.key, m.iv, bytes(b), b"", dec)
                    return out
                r = ctx(up, fin)
                r.finalize_with_tag = lambda _t: fin()
                return r
            if m.name in ("CTR", "OFB", "CFB", "CFB8"):
                st = _Stream(Aes(a.key), {"CFB8": "cfb"}.get(m.name, m.name.lower()), m.iv, 1 if m.name == "CFB8" else 16)
                return ctx(lambda d: st.run(d, dec))
            o = AesObj(a.key, 1 if m.name == "ECB" else 2, getattr(m, "iv", None))
            left = bytearray()

            def update(d):
                left.extend(d)
                n = len(left) // 16 * 16
                got, left[:n] = bytes(left[:n]), b""
                return o._do(got, dec) if got else b""
            return ctx(update)

        def encryptor(self):
            return self._make(False)

        def decryptor(self):
            return self._make(True)
    sys.modules[f"{c}.hazmat.primitives.ciphers"].Cipher = Cipher

    class AESGCM:
        def __init__(self, key):
            self.k = bytes(key)
            note("AES", ["GCM", f"key={self.k.hex()}"])

        def encrypt(self, nonce, data, aad):
            out, tag = gcm(self.k, bytes(nonce), bytes(data), aad or b"", False)
            return out + tag.ljust(16, b"\0")

        def decrypt(self, nonce, data, aad):
            out, tag = gcm(self.k, bytes(nonce), bytes(data[:-16]), aad or b"", True)
            if tag and tag != data[-16:]:
                raise sys.modules[f"{c}.exceptions"].InvalidTag
            return out
        generate_key = staticmethod(lambda bit_length: rnd(bit_length // 8))
    _mod(f"{c}.hazmat.primitives.ciphers.aead", AESGCM=AESGCM)
    _mod(f"{c}.hazmat.primitives.kdf")

    class PBKDF2HMAC:
        def __init__(self, algorithm, length, salt, iterations, backend=None):
            self.x = (algorithm.name, salt, iterations, length)

        def derive(self, pw):
            a, salt, it, n = self.x
            return hashlib.pbkdf2_hmac(a, pw, salt, it, n)
    _mod(f"{c}.hazmat.primitives.kdf.pbkdf2", PBKDF2HMAC=PBKDF2HMAC)

    class Fernet:
        def __init__(self, key, backend=None):
            import base64
            self.k = base64.urlsafe_b64decode(key)
            if len(self.k) != 32:
                raise ValueError("Fernet key must be 32 url-safe base64-encoded bytes.")
            note("Fernet", [f"key={key.decode() if isinstance(key, bytes) else key}"])

        @staticmethod
        def generate_key():
            import base64
            return base64.urlsafe_b64encode(rnd(32))

        def encrypt(self, d):
            import base64
            import time
            iv = rnd(16)
            b = b"\x80" + struct.pack(">Q", int(time.time())) + iv + cbc_enc(Aes(self.k[16:]), iv, pad(d))
            return base64.urlsafe_b64encode(b + _hmac.new(self.k[:16], b, "sha256").digest())

        def decrypt(self, t, ttl=None):
            import base64
            try:
                b = base64.urlsafe_b64decode(t)
                ok = b[:1] == b"\x80" and _hmac.new(self.k[:16], b[:-32], "sha256").digest() == b[-32:]
            except Exception:  # noqa: BLE001
                ok = False
            if not ok:
                raise InvalidToken
            return unpad(cbc_dec(Aes(self.k[16:]), b[9:25], b[25:-32]))
    InvalidToken = type("InvalidToken", (Exception,), {})
    _mod(f"{c}.fernet", Fernet=Fernet, InvalidToken=InvalidToken)


# --------------------------------------------------------------------------- the network
class Loose(dict):
    """A JSON answer nobody gave: any key is there, and empty."""

    def __missing__(self, k):
        return Loose()

    def __str__(self):
        return super().__str__() if self else ""


class Response:
    """200, with nothing in it (an address service: a documentation address)."""

    def __init__(self, url: str, method: str = "GET") -> None:
        import email.message
        import io
        self.url, self.method = url, method
        self.content = web_body(url)
        self.fp = self.raw = io.BytesIO(self.content)
        self.status = self.status_code = self.code = 200
        self.reason = self.msg = "OK"
        self.ok, self.encoding, self.history, self.version, self.length = True, "utf-8", [], 11, len(self.content)
        self.headers = email.message.Message()
        self.headers["Content-Type"] = "text/html"
        self.headers["Content-Length"] = str(len(self.content))
        self.cookies: dict = {}

    @property
    def text(self) -> str:
        return self.content.decode()

    def json(self, **_k):
        import json
        try:
            return Loose(json.loads(self.content))
        except ValueError:
            return Loose()

    def read(self, n=None, *_a, **_k):
        return self.fp.read(-1 if n is None else n)

    def readline(self, *a):
        return self.fp.readline(*a)

    def readinto(self, b):
        return self.fp.readinto(b)

    def iter_content(self, *_a, **_k):
        return iter([self.content] if self.content else [])

    def iter_lines(self, *_a, **_k):
        return iter(self.content.splitlines())

    def __iter__(self):
        return iter(self.content.splitlines(True))

    def info(self):
        return self.headers

    def getheader(self, n, default=None):
        return self.headers.get(n, default)

    def getheaders(self):
        return list(self.headers.items())

    def geturl(self):
        return self.url

    def getcode(self):
        return 200

    def isclosed(self):
        return False

    def close(self):
        return None
    release_conn = flush = raise_for_status = close

    def __enter__(self):
        return self

    def __exit__(self, *_e):
        return False

    def __bool__(self):
        return True


def requests_module(send) -> None:
    """``requests`` for a script that does not carry it: ``send(method, url, kwargs)`` records and answers."""
    names = ("RequestException", "ConnectionError", "HTTPError", "Timeout", "ConnectTimeout", "ReadTimeout", "TooManyRedirects", "InvalidURL",
             "SSLError", "MissingSchema", "ProxyError", "JSONDecodeError")
    exc: dict = {"RequestException": type("RequestException", (OSError,), {})}
    for n in names[1:]:
        exc[n] = type(n, (exc["RequestException"],), {})

    class Session:
        def __init__(self):
            self.headers, self.cookies, self.proxies, self.verify, self.auth, self.trust_env = {}, {}, {}, True, None, True

        def request(self, method, url, *a, **k):
            return send(method, url, k)

        def mount(self, *_a):
            return None
        close = mount

        def __enter__(self):
            return self

        def __exit__(self, *_e):
            return False
    for m in ("get", "post", "put", "delete", "head", "patch", "options"):
        setattr(Session, m, lambda self, url, data=None, _m=m, **k: self.request(_m.upper(), url, **({"data": data} if data is not None else {}), **k))
    top = {m: getattr(Session(), m) for m in ("get", "post", "put", "delete", "head", "patch", "options", "request")}
    r = _mod("requests", Session=Session, session=Session, Response=Response, __version__="2.31.0", codes=types.SimpleNamespace(ok=200, not_found=404), **top, **exc)
    _mod("requests.exceptions", **exc)
    _mod("requests.sessions", Session=Session)
    _mod("requests.adapters", HTTPAdapter=type("HTTPAdapter", (), {"__init__": lambda self, *a, **k: None}))
    _mod("requests.auth", HTTPBasicAuth=lambda u, p: (u, p))
    _mod("requests.packages")
    _mod("requests.packages.urllib3", disable_warnings=lambda *a: None)
    _mod("requests.packages.urllib3.exceptions", InsecureRequestWarning=type("InsecureRequestWarning", (Warning,), {}))
    r.packages = sys.modules["requests.packages"]


def mail_and_ftp(win, tried) -> None:
    """``smtplib``, ``ftplib``, ``imaplib`` and ``poplib``: the server, the account and what is sent, recorded."""
    import ftplib
    import imaplib
    import poplib
    import smtplib

    def client(name, scheme, port, methods, send):
        def init(self, host="", *a, **k):
            self._h = host
            if host:
                self.connect(host, *(a if scheme == "smtp" else ()))
            if scheme == "ftp" and (a or k.get("user")):
                self.login(*(a[:2] or (k.get("user"), k.get("passwd", ""))))

        def connect(self, host="localhost", p=0, *a, **k):
            self._h = f"{host}:{p or port}"
            win.event(f"{name}.connect", [self._h], "", "network", op="connect", url=f"{scheme}://{self._h}")
            tried()
            return (220, b"ready") if scheme == "smtp" else "220 ready"

        def make(m):
            def f(self, *a, **k):
                shown = [x.decode("latin-1", "replace") if isinstance(x, bytes) else x.as_string() if hasattr(x, "as_string") else x
                         for x in (*a, *k.values()) if not hasattr(x, "read")]
                win.event(f"{name}.{m}", shown, "accepted", "network")
                for x in a:
                    if hasattr(x, "read") and m.startswith("stor"):
                        win.keep(x.read(), str(a[0]).split(" ")[-1], f"file sent by FTP to {self._h}: {a[0]}")
                return send.get(m, {"smtp": (250, b"OK"), "imap": ("OK", [b""]), "pop3": b"+OK"}.get(scheme, "250 OK"))
            return f
        ns = {"__init__": init, "connect": connect, "__enter__": lambda s: s, "__exit__": lambda s, *e: False, "set_debuglevel": lambda *a: None,
              "set_pasv": lambda *a: None, "sock": None, "timeout": 30, **{m: make(m) for m in methods}}
        return type(name.split(".")[-1], (), ns)
    m = ("ehlo", "helo", "starttls", "login", "sendmail", "send_message", "quit", "close", "noop", "rset", "auth_plain", "ehlo_or_helo_if_needed")
    smtplib.SMTP = client("smtplib.SMTP", "smtp", 587, m, {"sendmail": {}, "send_message": {}})
    smtplib.SMTP_SSL = client("smtplib.SMTP_SSL", "smtp", 465, m, {"sendmail": {}, "send_message": {}})
    f = ("login", "cwd", "pwd", "mkd", "nlst", "dir", "storbinary", "storlines", "retrbinary", "retrlines", "delete", "rename", "sendcmd", "voidcmd", "quit", "close", "prot_p", "size")
    ftplib.FTP = client("ftplib.FTP", "ftp", 21, f, {"nlst": [], "pwd": "/", "size": 0})
    ftplib.FTP_TLS = client("ftplib.FTP_TLS", "ftp", 21, f, {"nlst": [], "pwd": "/", "size": 0})
    i = ("login", "select", "list", "search", "fetch", "store", "copy", "append", "expunge", "close", "logout", "uid", "create", "status", "noop", "starttls", "shutdown")
    imaplib.IMAP4 = client("imaplib.IMAP4", "imap", 143, i, {})
    imaplib.IMAP4_SSL = client("imaplib.IMAP4_SSL", "imap", 993, i, {})
    for c in (imaplib.IMAP4, imaplib.IMAP4_SSL):
        c.error = c.abort = c.readonly = type("error", (Exception,), {})
    q = ("user", "pass_", "stat", "list", "retr", "dele", "quit", "uidl", "top", "getwelcome", "stls")
    ends = {"stat": (0, 0), "list": (b"+OK", [], 0), "retr": (b"+OK", [], 0), "top": (b"+OK", [], 0), "uidl": (b"+OK", [], 0)}
    poplib.POP3 = client("poplib.POP3", "pop3", 110, q, ends)
    poplib.POP3_SSL = client("poplib.POP3_SSL", "pop3", 995, q, ends)
