"""Own Java class-file reader: constant pool, members and JVM bytecode → pseudo-code.

DocuTraceX's own reader of Java classes, next to the decompiler (Kuna): a pure-Python reader of the
class file format (JVMS §4) that rebuilds, method by method, readable
pseudo-code from the bytecode with a symbolic operand stack — enough for triage,
not a full decompiler:

- the class header (version, flags, super class, interfaces), fields with their
  constant values and methods with their descriptors;
- every call with its arguments, the receiver chain kept
  (``Runtime.getRuntime().exec(new String[]{"cmd.exe", "/c", …})``), objects
  built with ``new``, field reads / writes, ``return`` / ``throw``, branches as
  ``if (…) goto L<n>`` and labels;
- string literals, string concatenation folded both ways javac writes it
  (``StringBuilder.append`` chains for Java ≤ 8, ``invokedynamic
  makeConcatWithConstants`` for 9+), with locals that only ever hold a literal
  substituted — so a URL or a command line built in pieces comes out whole;
- lambdas (``invokedynamic`` LambdaMetafactory) as ``lambda -> Class.method``.

It also lists the referenced classes (imports), the calls and the strings, and
the behaviours worth a look (process execution, class loading from a URL or a
byte array, reflection, network, Base64, crypto…), each with the line it came
from. Nothing is executed: the bytes are only parsed. Malformed / truncated
classes and hostile inputs return what could be read, never raise.
"""

from __future__ import annotations

import json
import re
import struct
from dataclasses import dataclass, field
from typing import Any

MAGIC = b"\xca\xfe\xba\xbe"
MAX_CODE = 256 * 1024          # bytes of bytecode per method
MAX_METHODS = 2000
MAX_LINES = 20000

# Java SE version by class-file major version (45 = 1.1 … 69 = 25).
def java_version(major: int) -> str:
    if major >= 49:
        return str(major - 44)
    return {45: "1.1", 46: "1.2", 47: "1.3", 48: "1.4"}.get(major, "?")


# --- opcodes ---------------------------------------------------------------------------
# operand formats: b = s1, B = u1, h = s2, H = u2 (pool index), i = s4,
# "inc" = iinc, "iface" = invokeinterface, "indy" = invokedynamic, "table" / "lookup" = switches,
# "multi" = multianewarray, "wide".
_OPS: dict[int, tuple[str, str]] = {}


def _op(code: int, name: str, fmt: str = "") -> None:
    _OPS[code] = (name, fmt)


for _i, _n in enumerate(["nop", "aconst_null", "iconst_m1", "iconst_0", "iconst_1", "iconst_2", "iconst_3",
                         "iconst_4", "iconst_5", "lconst_0", "lconst_1", "fconst_0", "fconst_1", "fconst_2",
                         "dconst_0", "dconst_1"]):
    _op(_i, _n)
_op(16, "bipush", "b")
_op(17, "sipush", "h")
_op(18, "ldc", "B")
_op(19, "ldc_w", "H")
_op(20, "ldc2_w", "H")
for _i, _t in enumerate("ilfda"):
    _op(21 + _i, f"{_t}load", "B")
    _op(54 + _i, f"{_t}store", "B")
    for _k in range(4):
        _op(26 + _i * 4 + _k, f"{_t}load_{_k}")
        _op(59 + _i * 4 + _k, f"{_t}store_{_k}")
for _i, _t in enumerate("ilfdabcs"):
    _op(46 + _i, f"{_t}aload")
    _op(79 + _i, f"{_t}astore")
for _i, _n in enumerate(["pop", "pop2", "dup", "dup_x1", "dup_x2", "dup2", "dup2_x1", "dup2_x2", "swap"]):
    _op(87 + _i, _n)
for _i, _n in enumerate(["add", "sub", "mul", "div", "rem", "neg"]):
    for _k, _t in enumerate("ilfd"):
        _op(96 + _i * 4 + _k, f"{_t}{_n}")
for _i, _n in enumerate(["ishl", "lshl", "ishr", "lshr", "iushr", "lushr", "iand", "land", "ior", "lor",
                         "ixor", "lxor"]):
    _op(120 + _i, _n)
_op(132, "iinc", "inc")
for _i, _n in enumerate(["i2l", "i2f", "i2d", "l2i", "l2f", "l2d", "f2i", "f2l", "f2d", "d2i", "d2l", "d2f",
                         "i2b", "i2c", "i2s", "lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg"]):
    _op(133 + _i, _n)
for _i, _n in enumerate(["ifeq", "ifne", "iflt", "ifge", "ifgt", "ifle", "if_icmpeq", "if_icmpne", "if_icmplt",
                         "if_icmpge", "if_icmpgt", "if_icmple", "if_acmpeq", "if_acmpne", "goto", "jsr"]):
    _op(153 + _i, _n, "h")
_op(169, "ret", "B")
_op(170, "tableswitch", "table")
_op(171, "lookupswitch", "lookup")
for _i, _n in enumerate(["ireturn", "lreturn", "freturn", "dreturn", "areturn", "return"]):
    _op(172 + _i, _n)
for _i, _n in enumerate(["getstatic", "putstatic", "getfield", "putfield", "invokevirtual", "invokespecial",
                         "invokestatic"]):
    _op(178 + _i, _n, "H")
_op(185, "invokeinterface", "iface")
_op(186, "invokedynamic", "indy")
_op(187, "new", "H")
_op(188, "newarray", "B")
_op(189, "anewarray", "H")
for _i, _n in enumerate(["arraylength", "athrow"]):
    _op(190 + _i, _n)
_op(192, "checkcast", "H")
_op(193, "instanceof", "H")
_op(194, "monitorenter")
_op(195, "monitorexit")
_op(196, "wide", "wide")
_op(197, "multianewarray", "multi")
_op(198, "ifnull", "h")
_op(199, "ifnonnull", "h")
_op(200, "goto_w", "i")
_op(201, "jsr_w", "i")

_NEWARRAY = {4: "boolean", 5: "char", 6: "float", 7: "double", 8: "byte", 9: "short", 10: "int", 11: "long"}
_BINOPS = {"add": "+", "sub": "-", "mul": "*", "div": "/", "rem": "%", "shl": "<<", "shr": ">>", "ushr": ">>>",
           "and": "&", "or": "|", "xor": "^"}
_IFZ = {"ifeq": "==", "ifne": "!=", "iflt": "<", "ifge": ">=", "ifgt": ">", "ifle": "<="}
_IFCMP = {"if_icmpeq": "==", "if_icmpne": "!=", "if_icmplt": "<", "if_icmpge": ">=", "if_icmpgt": ">",
          "if_icmple": "<=", "if_acmpeq": "==", "if_acmpne": "!="}

# Behaviours worth a look, by owner class / method (JVM internal names).
_BEHAVIOURS: list[tuple[str, str, str]] = [
    ("exec", r"^java/lang/Runtime\.exec$|^java/lang/ProcessBuilder\.(<init>|start|command)$", "runs a process"),
    ("class_loading", (r"^java/net/URLClassLoader\.<init>$|\.defineClass\w*$|^java/lang/ClassLoader\.loadClass$|"
                       r"^java/lang/invoke/MethodHandles\$Lookup\.defineClass$|^sun/misc/Unsafe\.define\w*Class$"),
     "loads classes (URL / byte array)"),
    ("reflection", (r"^java/lang/Class\.(forName|getMethod|getDeclaredMethod|getDeclaredField|getField|"
                    r"getConstructor|getDeclaredConstructor|newInstance)$|"
                    r"^java/lang/reflect/\w+\.(invoke|newInstance|setAccessible)$|"
                    r"^java/lang/reflect/AccessibleObject\.setAccessible$"), "reflection"),
    ("network", (r"^java/net/(URL\.(<init>|openStream|openConnection)|Socket\.<init>|"
                 r"HttpURLConnection\.\w+|URLConnection\.getInputStream)$|^java/net/http/HttpClient\.send\w*$"),
     "network"),
    ("file_write", r"^java/io/FileOutputStream\.<init>$|^java/nio/file/Files\.(copy|write|newOutputStream)$",
     "writes files"),
    ("base64", r"^java/util/Base64\$Decoder\.decode$|^sun/misc/BASE64Decoder\.\w+$", "Base64 decoding"),
    ("crypto", r"^javax/crypto/(Cipher\.(getInstance|init|doFinal)|spec/SecretKeySpec\.<init>)$", "crypto"),
    ("script_engine", r"^javax/script/ScriptEngine(Manager)?\.\w+$", "script engine"),
    ("jndi", r"^javax/naming/(InitialContext|Context)\.lookup$", "JNDI lookup"),
    ("native", r"^java/lang/System\.load(Library)?$|^java/lang/Runtime\.load(Library)?$", "loads native code"),
    ("deserialization", r"^java/io/ObjectInputStream\.readObject$", "deserialization"),
    ("environment", r"^java/lang/System\.(getenv|getProperty)$", "reads the environment"),
]


# --- data model ------------------------------------------------------------------------

@dataclass
class ClassFile:
    ok: bool = False
    error: str = ""
    minor: int = 0
    major: int = 0
    pool: dict[int, tuple] = field(default_factory=dict)
    access: int = 0
    this: str = ""
    super: str = ""
    interfaces: list[str] = field(default_factory=list)
    fields: list[dict[str, Any]] = field(default_factory=list)
    methods: list[dict[str, Any]] = field(default_factory=list)
    attributes: dict[str, bytes] = field(default_factory=dict)
    bootstrap: list[tuple[int, list[int]]] = field(default_factory=list)


def _mutf8(b: bytes) -> str:
    """Java's modified UTF-8 (0xC0 0x80 for NUL, surrogate pairs as two 3-byte sequences)."""
    try:
        s = b.replace(b"\xc0\x80", b"\x00").decode("utf-8", "surrogatepass")
        return s.encode("utf-16", "surrogatepass").decode("utf-16")
    except (UnicodeDecodeError, UnicodeEncodeError):
        return b.decode("utf-8", "replace")


class _Reader:
    def __init__(self, data: bytes, pos: int = 0) -> None:
        self.d, self.p = data, pos

    def u1(self) -> int:
        v = self.d[self.p]
        self.p += 1
        return v

    def u2(self) -> int:
        v = struct.unpack_from(">H", self.d, self.p)[0]
        self.p += 2
        return v

    def u4(self) -> int:
        v = struct.unpack_from(">I", self.d, self.p)[0]
        self.p += 4
        return v

    def take(self, n: int) -> bytes:
        if n < 0 or self.p + n > len(self.d):
            raise struct.error("truncated")
        v = self.d[self.p:self.p + n]
        self.p += n
        return v


def parse(data: bytes) -> ClassFile:
    cf = ClassFile()
    if data[:4] != MAGIC or len(data) < 10:
        cf.error = "not a class file"
        return cf
    r = _Reader(data, 4)
    try:
        cf.minor, cf.major = r.u2(), r.u2()
        count = r.u2()
        i = 1
        while i < count:
            tag = r.u1()
            if tag == 1:
                cf.pool[i] = ("Utf8", _mutf8(r.take(r.u2())))
            elif tag == 3:
                cf.pool[i] = ("Integer", struct.unpack(">i", r.take(4))[0])
            elif tag == 4:
                cf.pool[i] = ("Float", struct.unpack(">f", r.take(4))[0])
            elif tag == 5:
                cf.pool[i] = ("Long", struct.unpack(">q", r.take(8))[0])
                i += 1
            elif tag == 6:
                cf.pool[i] = ("Double", struct.unpack(">d", r.take(8))[0])
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                cf.pool[i] = ({7: "Class", 8: "String", 16: "MethodType", 19: "Module", 20: "Package"}[tag], r.u2())
            elif tag in (9, 10, 11, 12, 17, 18):
                cf.pool[i] = ({9: "Fieldref", 10: "Methodref", 11: "InterfaceMethodref", 12: "NameAndType",
                               17: "Dynamic", 18: "InvokeDynamic"}[tag], r.u2(), r.u2())
            elif tag == 15:
                cf.pool[i] = ("MethodHandle", r.u1(), r.u2())
            else:
                raise ValueError(f"unknown constant pool tag {tag} at entry {i}")
            i += 1
        cf.access = r.u2()
        cf.this, cf.super = _class_name(cf, r.u2()), _class_name(cf, r.u2())
        cf.interfaces = [_class_name(cf, r.u2()) for _ in range(r.u2())]
        for kind in ("fields", "methods"):
            items = getattr(cf, kind)
            for _ in range(r.u2()):
                acc, name, desc = r.u2(), _utf(cf, r.u2()), _utf(cf, r.u2())
                attrs = {}
                for _a in range(r.u2()):
                    an = _utf(cf, r.u2())
                    attrs[an] = r.take(r.u4())
                if len(items) < MAX_METHODS:
                    items.append({"access": acc, "name": name, "descriptor": desc, "attributes": attrs})
        for _a in range(r.u2()):
            an = _utf(cf, r.u2())
            cf.attributes[an] = r.take(r.u4())
        cf.ok = True
    except (IndexError, struct.error, ValueError) as exc:
        cf.error = f"truncated or malformed class file: {exc}"[:200]
        cf.ok = bool(cf.pool)
    bsm = cf.attributes.get("BootstrapMethods")
    if bsm:
        try:
            br = _Reader(bsm)
            for _ in range(br.u2()):
                ref = br.u2()
                cf.bootstrap.append((ref, [br.u2() for _a in range(br.u2())]))
        except (IndexError, struct.error):
            pass
    return cf


def _utf(cf: ClassFile, idx: int) -> str:
    e = cf.pool.get(idx)
    return e[1] if e and e[0] == "Utf8" else ""


def _class_name(cf: ClassFile, idx: int) -> str:
    e = cf.pool.get(idx)
    return _utf(cf, e[1]) if e and e[0] == "Class" else ""


def _nat(cf: ClassFile, idx: int) -> tuple[str, str]:
    e = cf.pool.get(idx)
    return (_utf(cf, e[1]), _utf(cf, e[2])) if e and e[0] == "NameAndType" else ("", "")


def member_ref(cf: ClassFile, idx: int) -> tuple[str, str, str]:
    """Fieldref / Methodref / InterfaceMethodref → (owner, name, descriptor)."""
    e = cf.pool.get(idx)
    if not e or e[0] not in ("Fieldref", "Methodref", "InterfaceMethodref"):
        return "", "", ""
    return (_class_name(cf, e[1]), *_nat(cf, e[2]))


# --- descriptors -----------------------------------------------------------------------

_PRIM = {"B": "byte", "C": "char", "D": "double", "F": "float", "I": "int", "J": "long", "S": "short",
         "Z": "boolean", "V": "void"}


def _one_type(desc: str, i: int) -> tuple[str, int]:
    dims = 0
    while i < len(desc) and desc[i] == "[":
        dims += 1
        i += 1
    if i >= len(desc):
        return "?", i
    if desc[i] == "L":
        j = desc.find(";", i)
        if j < 0:
            return "?", len(desc)
        t, i = simple(desc[i + 1:j]), j + 1
    else:
        t, i = _PRIM.get(desc[i], "?"), i + 1
    return t + "[]" * dims, i


def method_types(desc: str) -> tuple[list[str], str]:
    """``(Ljava/lang/String;[B)V`` → (["String", "byte[]"], "void")."""
    params: list[str] = []
    if not desc.startswith("("):
        return params, "?"
    i = 1
    while i < len(desc) and desc[i] != ")":
        t, i = _one_type(desc, i)
        params.append(t)
        if len(params) > 255:
            break
    ret, _ = _one_type(desc, i + 1) if i < len(desc) else ("?", 0)
    return params, ret


def field_type(desc: str) -> str:
    return _one_type(desc, 0)[0]


def simple(internal: str) -> str:
    """``java/lang/Runtime`` → ``Runtime``; ``a/b/Outer$Inner`` → ``Outer.Inner``."""
    if internal.startswith("["):
        return _one_type(internal, 0)[0]
    return internal.rsplit("/", 1)[-1].replace("$", ".")


def dotted(internal: str) -> str:
    return internal.replace("/", ".")


def _slots(t: str) -> int:
    return 2 if t in ("long", "double") else 1


# --- symbolic execution ----------------------------------------------------------------

def jstr(s: str) -> str:
    """A Java string literal."""
    out = ['"']
    for ch in s:
        o = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif o < 0x20 or 0x7f <= o < 0xa0:
            out.append(f"\\u{o:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


class Val:
    """One operand-stack value: its source text, and what is known of it."""

    __slots__ = ("cls", "elems", "emitted", "kind", "lit", "parts", "text")

    def __init__(self, text: str, kind: str = "expr", lit: Any = None) -> None:
        self.text = text
        self.kind = kind           # expr, lit (lit = Python value), new, sb (StringBuilder), array, call
        self.lit = lit
        self.parts: list[Val] = []
        self.elems: dict[int, Val] = {}
        self.cls = ""
        self.emitted = False

    def render(self) -> str:
        if self.kind == "array" and self.elems:
            n = max(self.elems) + 1
            items = ", ".join(self.elems[i].render() if i in self.elems else "null" for i in range(min(n, 64)))
            return f"new {self.cls}[]{{{items}}}"
        return self.text


def _lit(v: Any) -> Val:
    if isinstance(v, str):
        return Val(jstr(v), "lit", v)
    if isinstance(v, bool):
        return Val("true" if v else "false", "lit", v)
    if v is None:
        return Val("null", "lit", None)
    return Val(repr(v) if not isinstance(v, float) else (f"{v}f" if abs(v) < 1e7 else repr(v)), "lit", v)


def _concat(parts: list[Val]) -> Val:
    """String concatenation; folded to one literal when every part is known."""
    if parts and all(p.kind == "lit" for p in parts):
        s = "".join("null" if p.lit is None else (("true" if p.lit else "false") if isinstance(p.lit, bool)
                                                   else str(p.lit)) for p in parts)
        return _lit(s)
    return Val(" + ".join(p.render() for p in parts) or '""')


@dataclass
class Call:
    owner: str
    name: str
    descriptor: str
    args: list[str]
    text: str
    line: int
    method: str


class _Method:
    def __init__(self, cf: ClassFile, m: dict[str, Any], out: _Out) -> None:
        self.cf, self.m, self.out = cf, m, out
        self.static = bool(m["access"] & 0x0008)
        params, self.ret = method_types(m["descriptor"])
        self.local_names: dict[int, str] = {}
        slot = 0
        if not self.static:
            self.local_names[0] = "this"
            slot = 1
        for i, t in enumerate(params):
            self.local_names[slot] = f"p{i + 1}"
            slot += _slots(t)
        self.params = params
        self.consts: dict[int, Val | None] = {}     # slot → literal it holds (None = assigned more than once)
        self.lines: list[str] = []

    def lname(self, slot: int) -> str:
        return self.local_names.get(slot, f"v{slot}")

    def emit(self, s: str) -> None:
        if len(self.out.lines) < MAX_LINES:
            self.lines.append(s)


def _instructions(code: bytes) -> list[tuple[int, int, str, tuple]]:
    """Decode bytecode → [(pc, opcode, name, operands)]. Stops at the first undecodable byte."""
    out: list[tuple[int, int, str, tuple]] = []
    pc = 0
    n = len(code)
    while pc < n:
        op = code[pc]
        name, fmt = _OPS.get(op, (f"op_{op:02x}", "?"))
        start = pc
        pc += 1
        try:
            if fmt == "":
                args: tuple = ()
            elif fmt == "b":
                args = (struct.unpack_from(">b", code, pc)[0],)
                pc += 1
            elif fmt == "B":
                args = (code[pc],)
                pc += 1
            elif fmt == "h":
                args = (struct.unpack_from(">h", code, pc)[0],)
                pc += 2
            elif fmt == "H":
                args = (struct.unpack_from(">H", code, pc)[0],)
                pc += 2
            elif fmt == "i":
                args = (struct.unpack_from(">i", code, pc)[0],)
                pc += 4
            elif fmt == "inc":
                args = (code[pc], struct.unpack_from(">b", code, pc + 1)[0])
                pc += 2
            elif fmt == "iface":
                args = (struct.unpack_from(">H", code, pc)[0], code[pc + 2])
                pc += 4
            elif fmt == "indy":
                args = (struct.unpack_from(">H", code, pc)[0],)
                pc += 4
            elif fmt == "multi":
                args = (struct.unpack_from(">H", code, pc)[0], code[pc + 2])
                pc += 3
            elif fmt == "wide":
                op2 = code[pc]
                name = "wide_" + _OPS.get(op2, ("?", ""))[0]
                if op2 == 132:
                    args = (struct.unpack_from(">H", code, pc + 1)[0], struct.unpack_from(">h", code, pc + 3)[0])
                    pc += 5
                else:
                    args = (struct.unpack_from(">H", code, pc + 1)[0],)
                    pc += 3
                op = op2
            elif fmt == "table":
                pc += (4 - pc % 4) % 4
                default, low, high = struct.unpack_from(">iii", code, pc)
                pc += 12
                if not 0 <= high - low < 65536:
                    break
                offs = struct.unpack_from(f">{high - low + 1}i", code, pc)
                pc += 4 * (high - low + 1)
                args = (default, {low + i: o for i, o in enumerate(offs)})
            elif fmt == "lookup":
                pc += (4 - pc % 4) % 4
                default, npairs = struct.unpack_from(">ii", code, pc)
                pc += 8
                if not 0 <= npairs < 65536:
                    break
                pairs = struct.unpack_from(f">{2 * npairs}i", code, pc)
                pc += 8 * npairs
                args = (default, {pairs[2 * i]: pairs[2 * i + 1] for i in range(npairs)})
            else:
                break
        except (struct.error, IndexError):
            break
        out.append((start, op, name, args))
    return out


def _const(cf: ClassFile, idx: int) -> Val:
    e = cf.pool.get(idx)
    if not e:
        return Val(f"const#{idx}")
    kind = e[0]
    if kind == "String":
        return _lit(_utf(cf, e[1]))
    if kind in ("Integer", "Long", "Float", "Double"):
        return _lit(e[1])
    if kind == "Class":
        return Val(f"{simple(_utf(cf, e[1]))}.class")
    if kind == "MethodType":
        return Val(f"MethodType({_utf(cf, e[1])})")
    if kind == "MethodHandle":
        owner, name, _d = member_ref(cf, e[2])
        return Val(f"{simple(owner)}::{name}")
    if kind == "Dynamic":
        return Val(f"condy {_nat(cf, e[2])[0]}")
    return Val(f"const#{idx}")


class _Out:
    def __init__(self) -> None:
        self.lines: list[str] = []
        self.calls: list[Call] = []
        self.strings: list[str] = []
        self.behaviours: list[dict[str, Any]] = []


def _pop(stack: list[Val], n: int = 1) -> list[Val]:
    got = []
    for _ in range(n):
        got.append(stack.pop() if stack else Val("?"))
    return got[::-1]


def _decompile_method(cf: ClassFile, m: dict[str, Any], out: _Out) -> list[str]:
    meth = _Method(cf, m, out)
    acc = m["access"]
    mods = " ".join(w for b, w in ((0x0001, "public"), (0x0002, "private"), (0x0004, "protected"),
                                   (0x0008, "static"), (0x0010, "final"), (0x0020, "synchronized"),
                                   (0x0100, "native"), (0x0400, "abstract")) if acc & b)
    plist = ", ".join(f"{t} {meth.lname(s)}" for t, s in zip(meth.params, _param_slots(meth), strict=False))
    name = m["name"]
    head = (f"{mods} {simple(cf.this)}({plist})" if name == "<init>" else
            "static {}" if name == "<clinit>" else f"{mods} {meth.ret} {name}({plist})").strip()
    code_attr = m["attributes"].get("Code")
    if code_attr is None or len(code_attr) < 8:
        return [head + ";"]
    try:
        _ms, _ml, code_len = struct.unpack_from(">HHI", code_attr, 0)
        code = code_attr[8:8 + min(code_len, MAX_CODE)]
        p = 8 + code_len
        handlers = {}
        if p + 2 <= len(code_attr):
            for k in range(struct.unpack_from(">H", code_attr, p)[0]):
                _s, _e, h, ct = struct.unpack_from(">HHHH", code_attr, p + 2 + 8 * k)
                handlers[h] = simple(_class_name(cf, ct)) if ct else "Throwable"
    except struct.error:
        return [head + " { /* unreadable Code attribute */ }"]
    insns = _instructions(code)
    targets: set[int] = set(handlers)
    for pc, _op_, nm, args in insns:
        if nm in _IFZ or nm in _IFCMP or nm in ("goto", "goto_w", "ifnull", "ifnonnull", "jsr", "jsr_w"):
            targets.add(pc + args[0])
        elif nm in ("tableswitch", "lookupswitch"):
            targets.add(pc + args[0])
            targets.update(pc + o for o in args[1].values())
    # locals that only ever receive one literal: substituted where read
    stores: dict[int, int] = {}
    for _pc, _o, nm, args in insns:
        sl = _store_slot(nm, args)
        if sl is not None:
            stores[sl] = stores.get(sl, 0) + 1
    stack: list[Val] = []
    meth.emit(head + " {")
    for pc, op, nm, args in insns:
        if pc in targets:
            if pc in handlers:
                stack = [Val(f"caught_{handlers[pc]}")]
                meth.emit(f"  L{pc}: // catch {handlers[pc]}")
            else:
                meth.emit(f"  L{pc}:")
        try:
            _step(cf, meth, out, stack, pc, op, nm, args, stores)
        except Exception as exc:  # noqa: BLE001  (a hostile method never breaks the class)
            meth.emit(f"    /* {nm} at {pc}: {type(exc).__name__} */")
            stack = []
    meth.emit("}")
    return meth.lines


def _param_slots(meth: _Method) -> list[int]:
    slot = 0 if meth.static else 1
    out = []
    for t in meth.params:
        out.append(slot)
        slot += _slots(t)
    return out


def _store_slot(nm: str, args: tuple) -> int | None:
    m = re.fullmatch(r"(?:wide_)?([ilfda])store(?:_(\d))?", nm)
    if not m:
        return None
    return int(m.group(2)) if m.group(2) is not None else (args[0] if args else None)


def _load_slot(nm: str, args: tuple) -> int | None:
    m = re.fullmatch(r"(?:wide_)?([ilfda])load(?:_(\d))?", nm)
    if not m:
        return None
    return int(m.group(2)) if m.group(2) is not None else (args[0] if args else None)


def _record_call(cf: ClassFile, meth: _Method, out: _Out, owner: str, name: str, desc: str,
                 args: list[Val], text: str) -> None:
    rendered = [a.render() for a in args]
    call = Call(owner, name, desc, rendered, text, len(meth.lines), meth.m["name"])
    out.calls.append(call)
    for a in args:
        _collect_strings(out, a)
    key = f"{owner}.{name}"
    for tag, rx, label in _BEHAVIOURS:
        if re.search(rx, key):
            out.behaviours.append({"kind": tag, "label": label, "call": f"{dotted(owner)}.{name}",
                                   "text": text[:400], "method": meth.m["name"]})


def _collect_strings(out: _Out, v: Val) -> None:
    if v.kind == "lit" and isinstance(v.lit, str) and v.lit:
        out.strings.append(v.lit)
    for e in v.elems.values():
        _collect_strings(out, e)


def _step(cf: ClassFile, meth: _Method, out: _Out, stack: list[Val], pc: int, op: int, nm: str,
          args: tuple, stores: dict[int, int]) -> None:
    emit = meth.emit
    if nm == "nop":
        return
    if nm == "aconst_null":
        stack.append(_lit(None))
    elif nm.startswith(("iconst_", "lconst_", "fconst_", "dconst_")):
        v = nm.split("_")[1]
        stack.append(_lit(-1 if v == "m1" else (float(v) if nm[0] in "fd" else int(v))))
    elif nm in ("bipush", "sipush"):
        stack.append(_lit(args[0]))
    elif nm in ("ldc", "ldc_w", "ldc2_w"):
        v = _const(cf, args[0])
        if v.kind == "lit" and isinstance(v.lit, str):
            out.strings.append(v.lit)
        stack.append(v)
    elif (sl := _load_slot(nm, args)) is not None:
        c = meth.consts.get(sl)
        stack.append(c if c is not None and stores.get(sl) == 1 else Val(meth.lname(sl)))
    elif (sl := _store_slot(nm, args)) is not None:
        v = _pop(stack)[0]
        if v.kind == "lit" and stores.get(sl) == 1:
            meth.consts[sl] = v
        emit(f"    {meth.lname(sl)} = {v.render()};")
    elif nm == "iinc":
        meth.consts[args[0]] = None
        emit(f"    {meth.lname(args[0])} += {args[1]};")
    elif nm == "wide_iinc":
        emit(f"    {meth.lname(args[0])} += {args[1]};")
    elif nm.endswith("aload") and len(nm) == 6:
        a, i = _pop(stack, 2)
        stack.append(Val(f"{a.render()}[{i.render()}]"))
    elif nm.endswith("astore") and len(nm) == 7:
        a, i, v = _pop(stack, 3)
        if a.kind == "array" and i.kind == "lit" and isinstance(i.lit, int) and 0 <= i.lit < 4096:
            a.elems[i.lit] = v
        else:
            emit(f"    {a.render()}[{i.render()}] = {v.render()};")
    elif nm in ("pop", "pop2"):
        v = _pop(stack)[0]
        if v.kind in ("call", "new") and not v.emitted:
            emit(f"    {v.render()};")
    elif nm == "dup":
        v = stack[-1] if stack else Val("?")
        stack.append(v)
    elif nm == "dup_x1":
        a, b = _pop(stack, 2)
        stack.extend([b, a, b])
    elif nm == "dup_x2":
        a, b, c = _pop(stack, 3)
        stack.extend([c, a, b, c])
    elif nm == "dup2" or nm in ("dup2_x1", "dup2_x2"):                         # a long / double counts as one value here
        v = stack[-1] if stack else Val("?")
        stack.append(v)
    elif nm == "swap":
        a, b = _pop(stack, 2)
        stack.extend([b, a])
    elif nm[1:] in _BINOPS and nm[0] in "ilfd":
        a, b = _pop(stack, 2)
        stack.append(_fold(a, b, _BINOPS[nm[1:]], nm[0]))
    elif nm[1:] == "neg":
        a = _pop(stack)[0]
        stack.append(_lit(-a.lit) if a.kind == "lit" and isinstance(a.lit, (int, float)) else Val(f"-{a.render()}"))
    elif re.fullmatch(r"[ilfd]2[ilfdbcs]", nm):
        a = _pop(stack)[0]
        to = {"i": "int", "l": "long", "f": "float", "d": "double", "b": "byte", "c": "char", "s": "short"}[nm[2]]
        if a.kind == "lit" and isinstance(a.lit, (int, float)) and to == "char":
            stack.append(_lit(chr(int(a.lit) & 0xFFFF)) if 0 <= int(a.lit) < 0x110000 else Val(f"(char) {a.text}"))
        else:
            stack.append(Val(f"({to}) {a.render()}") if to in ("byte", "char", "short", "int") else a)
    elif nm in ("lcmp", "fcmpl", "fcmpg", "dcmpl", "dcmpg"):
        a, b = _pop(stack, 2)
        stack.append(Val(f"compare({a.render()}, {b.render()})"))
    elif nm in _IFZ:
        a = _pop(stack)[0]
        emit(f"    if ({a.render()} {_IFZ[nm]} 0) goto L{pc + args[0]};")
    elif nm in _IFCMP:
        a, b = _pop(stack, 2)
        emit(f"    if ({a.render()} {_IFCMP[nm]} {b.render()}) goto L{pc + args[0]};")
    elif nm in ("ifnull", "ifnonnull"):
        a = _pop(stack)[0]
        emit(f"    if ({a.render()} {'==' if nm == 'ifnull' else '!='} null) goto L{pc + args[0]};")
    elif nm in ("goto", "goto_w"):
        emit(f"    goto L{pc + args[0]};")
    elif nm in ("jsr", "jsr_w"):
        stack.append(Val("retaddr"))
        emit(f"    jsr L{pc + args[0]};")
    elif nm == "ret":
        emit("    ret;")
    elif nm in ("tableswitch", "lookupswitch"):
        k = _pop(stack)[0]
        cases = ", ".join(f"{c}: L{pc + o}" for c, o in list(args[1].items())[:32])
        emit(f"    switch ({k.render()}) {{ {cases}{', ' if cases else ''}default: L{pc + args[0]} }}")
    elif nm.endswith("return") and nm != "return":
        emit(f"    return {_pop(stack)[0].render()};")
    elif nm == "return":
        emit("    return;")
    elif nm in ("getstatic", "getfield"):
        owner, name, _desc = member_ref(cf, args[0])
        base = simple(owner) if nm == "getstatic" else _pop(stack)[0].render()
        stack.append(Val(f"{base}.{name}"))
    elif nm in ("putstatic", "putfield"):
        owner, name, _desc = member_ref(cf, args[0])
        v = _pop(stack)[0]
        base = simple(owner) if nm == "putstatic" else _pop(stack)[0].render()
        _collect_strings(out, v)
        emit(f"    {base}.{name} = {v.render()};")
    elif nm in ("invokevirtual", "invokespecial", "invokestatic", "invokeinterface"):
        _invoke(cf, meth, out, stack, nm, args[0])
    elif nm == "invokedynamic":
        _indy(cf, meth, out, stack, args[0])
    elif nm == "new":
        v = Val(f"new {simple(_class_name(cf, args[0]))}", "new")
        v.cls = _class_name(cf, args[0])
        stack.append(v)
    elif nm == "newarray":
        n = _pop(stack)[0]
        v = Val(f"new {_NEWARRAY.get(args[0], '?')}[{n.render()}]", "array")
        v.cls = _NEWARRAY.get(args[0], "?")
        stack.append(v)
    elif nm == "anewarray":
        n = _pop(stack)[0]
        cls = simple(_class_name(cf, args[0]))
        v = Val(f"new {cls}[{n.render()}]", "array")
        v.cls = cls
        stack.append(v)
    elif nm == "multianewarray":
        dims = _pop(stack, args[1])
        stack.append(Val(f"new {simple(_class_name(cf, args[0]))}" + "".join(f"[{d.render()}]" for d in dims)))
    elif nm == "arraylength":
        stack.append(Val(f"{_pop(stack)[0].render()}.length"))
    elif nm == "athrow":
        emit(f"    throw {_pop(stack)[0].render()};")
    elif nm == "checkcast":
        pass                                   # the value keeps its text (and its literal)
    elif nm == "instanceof":
        a = _pop(stack)[0]
        stack.append(Val(f"({a.render()} instanceof {simple(_class_name(cf, args[0]))})"))
    elif nm in ("monitorenter", "monitorexit"):
        a = _pop(stack)[0]
        if nm == "monitorenter":
            emit(f"    synchronized ({a.render()})")
    else:
        emit(f"    /* {nm} */")


def _fold(a: Val, b: Val, op: str, t: str) -> Val:
    if a.kind == "lit" and b.kind == "lit" and isinstance(a.lit, (int, float)) and isinstance(b.lit, (int, float)) \
            and not isinstance(a.lit, bool) and not isinstance(b.lit, bool):
        x, y = a.lit, b.lit
        try:
            if t in "il":
                bits = 32 if t == "i" else 64
                mask = (1 << bits) - 1
                if op in ("/", "%") and y == 0:
                    raise ZeroDivisionError
                r = {"+": x + y, "-": x - y, "*": x * y, "/": int(x / y) if op == "/" else 0,
                     "%": (abs(x) % abs(y)) * (1 if x >= 0 else -1) if op == "%" else 0,
                     "<<": x << (y & (bits - 1)), ">>": x >> (y & (bits - 1)),
                     ">>>": (x & mask) >> (y & (bits - 1)), "&": x & y, "|": x | y, "^": x ^ y}[op]
                r &= mask
                if r >> (bits - 1):
                    r -= 1 << bits
                return _lit(r)
            if op in ("+", "-", "*", "/"):
                return _lit({"+": x + y, "-": x - y, "*": x * y, "/": x / y}[op])
        except (ZeroDivisionError, OverflowError, KeyError):
            pass
    return Val(f"({a.render()} {op} {b.render()})")


def _invoke(cf: ClassFile, meth: _Method, out: _Out, stack: list[Val], nm: str, idx: int) -> None:
    owner, name, desc = member_ref(cf, idx)
    params, ret = method_types(desc)
    args = _pop(stack, len(params))
    recv = _pop(stack)[0] if nm != "invokestatic" else None
    arg_text = ", ".join(a.render() for a in args)
    if name == "<init>":
        assert recv is not None
        if recv.kind == "new":
            if owner in ("java/lang/StringBuilder", "java/lang/StringBuffer"):
                recv.kind = "sb"
                recv.parts = list(args) if args and args[0].kind == "lit" and isinstance(args[0].lit, str) else (
                    [args[0]] if args and params[0] == "String" else [])
                recv.text = f"new {simple(owner)}()"
                return
            recv.text = f"new {simple(owner)}({arg_text})"
            recv.kind = "call"
            _record_call(cf, meth, out, owner, name, desc, args, recv.text)
            if not any(v is recv for v in stack):
                meth.emit(f"    {recv.text};")
                recv.emitted = True
        else:
            meth.emit(f"    {'super' if recv.text == 'this' and owner != cf.this else recv.render()}({arg_text});")
        return
    if recv is not None and recv.kind == "sb":
        if name == "append" and len(args) == 1:
            recv.parts.append(args[0])
            stack.append(recv)
            return
        if name == "toString":
            v = _concat(recv.parts)
            _collect_strings(out, v)
            stack.append(v)
            return
    base = simple(owner) if recv is None else recv.render()
    text = f"{base}.{name}({arg_text})"
    _record_call(cf, meth, out, owner, name, desc, args, text)
    v = Val(text, "call")
    if ret == "void":
        meth.emit(f"    {text};")
    else:
        stack.append(v)


def _indy(cf: ClassFile, meth: _Method, out: _Out, stack: list[Val], idx: int) -> None:
    e = cf.pool.get(idx)
    bsm_i, nat = (e[1], e[2]) if e and e[0] == "InvokeDynamic" else (-1, 0)
    name, desc = _nat(cf, nat)
    params, ret = method_types(desc)
    args = _pop(stack, len(params))
    bsm_ref, bsm_args = cf.bootstrap[bsm_i] if 0 <= bsm_i < len(cf.bootstrap) else (0, [])
    mh = cf.pool.get(bsm_ref)
    _bo, bsm_name, _d = member_ref(cf, mh[2]) if mh and mh[0] == "MethodHandle" else ("", "", "")
    if bsm_name in ("makeConcatWithConstants", "makeConcat"):
        recipe = _const(cf, bsm_args[0]).lit if bsm_name == "makeConcatWithConstants" and bsm_args else None
        consts = [_const(cf, a) for a in bsm_args[1:]]
        parts: list[Val] = []
        if isinstance(recipe, str):
            ai = ci = 0
            buf = ""
            for ch in recipe:
                if ch in "\x01\x02":
                    if buf:
                        parts.append(_lit(buf))
                        buf = ""
                    if ch == "\x01":
                        parts.append(args[ai] if ai < len(args) else Val("?"))
                        ai += 1
                    else:
                        parts.append(consts[ci] if ci < len(consts) else Val("?"))
                        ci += 1
                else:
                    buf += ch
            if buf:
                parts.append(_lit(buf))
            for p in parts:
                if p.kind == "lit" and isinstance(p.lit, str) and p.lit:
                    out.strings.append(p.lit)
        else:
            parts = list(args)
        v = _concat(parts)
        _collect_strings(out, v)
        stack.append(v)
        return
    if bsm_name in ("metafactory", "altMetafactory") and len(bsm_args) >= 2:
        target = cf.pool.get(bsm_args[1])
        towner, tname, _td = member_ref(cf, target[2]) if target and target[0] == "MethodHandle" else ("", "?", "")
        cap = ", ".join(a.render() for a in args)
        stack.append(Val(f"lambda[{name}]({cap}) -> {simple(towner)}.{tname}"))
        return
    v = Val(f"indy {bsm_name or '?'}:{name}({', '.join(a.render() for a in args)})", "call")
    if ret == "void":
        meth.emit(f"    {v.text};")
    else:
        stack.append(v)


# --- the whole class ---------------------------------------------------------------------

def _field_value(cf: ClassFile, f: dict[str, Any]) -> str:
    cv = f["attributes"].get("ConstantValue")
    if cv and len(cv) >= 2:
        v = _const(cf, struct.unpack(">H", cv[:2])[0])
        return f" = {v.render()}"
    return ""


def analyze(data: bytes, name: str = "") -> dict[str, Any]:
    """A .class → header, members, pseudo-code, imports, calls, strings and behaviours."""
    cf = parse(data)
    res: dict[str, Any] = {"engine": "docutracex", "ok": cf.ok, "error": cf.error, "name": name}
    if not cf.pool:
        return res
    out = _Out()
    kind = "interface" if cf.access & 0x0200 else "enum" if cf.access & 0x4000 else "class"
    res.update({"version": f"{cf.major}.{cf.minor}", "java": java_version(cf.major), "class": dotted(cf.this),
                "super": dotted(cf.super), "interfaces": [dotted(i) for i in cf.interfaces], "kind": kind,
                "source_file": _utf(cf, struct.unpack(">H", cf.attributes["SourceFile"][:2])[0])
                if len(cf.attributes.get("SourceFile", b"")) >= 2 else ""})
    lines = [f"// {kind} {dotted(cf.this)} (class file {cf.major}.{cf.minor}, Java {java_version(cf.major)})"]
    refs = sorted({_class_name(cf, i) for i, e in cf.pool.items() if e[0] == "Class"} - {cf.this, ""})
    imports = sorted({dotted(r) for r in refs if not r.startswith("[")})
    lines += [f"import {i};" for i in imports] + [""]
    ext = f" extends {simple(cf.super)}" if cf.super and cf.super != "java/lang/Object" else ""
    impl = f" implements {', '.join(simple(i) for i in cf.interfaces)}" if cf.interfaces else ""
    lines.append(f"{kind} {simple(cf.this)}{ext}{impl} {{")
    for f in cf.fields:
        static = "static " if f["access"] & 0x0008 else ""
        lines.append(f"  {static}{field_type(f['descriptor'])} {f['name']}{_field_value(cf, f)};")
        cv = f["attributes"].get("ConstantValue")
        if cv and len(cv) >= 2:
            v = _const(cf, struct.unpack(">H", cv[:2])[0])
            if v.kind == "lit" and isinstance(v.lit, str) and v.lit:
                out.strings.append(v.lit)
    out.lines = lines
    for m in cf.methods:
        out.lines.append("")
        body = _decompile_method(cf, m, out)
        out.lines += ["  " + x for x in body]
        if len(out.lines) > MAX_LINES:
            out.lines.append("  /* … truncated */")
            break
    out.lines.append("}")
    seen: set[str] = set()
    strings = [s for s in out.strings if not (s in seen or seen.add(s))]
    res.update({
        "imports": imports,
        "fields": [{"name": f["name"], "type": field_type(f["descriptor"])} for f in cf.fields][:500],
        "methods": [{"name": m["name"], "descriptor": m["descriptor"]} for m in cf.methods][:500],
        "calls": [{"call": f"{dotted(c.owner)}.{c.name}", "args": c.args, "text": c.text[:500], "method": c.method}
                  for c in out.calls][:3000],
        "strings": strings[:3000],
        "behaviours": out.behaviours[:500],
        "code": "\n".join(out.lines),
    })
    return res


# --- comparison with the decompiler -------------------------------------------------------------------

_JAVA_ESC = re.compile(r"\\(u[0-9a-fA-F]{4}|[btnfr\"'\\]|[0-7]{1,3})")


def _unescape(s: str) -> str:
    def one(m: re.Match[str]) -> str:
        g = m.group(1)
        if g[0] == "u":
            return chr(int(g[1:], 16))
        if g[0] in "01234567":
            return chr(int(g, 8))
        return {"b": "\b", "t": "\t", "n": "\n", "f": "\f", "r": "\r"}.get(g, g)
    return _JAVA_ESC.sub(one, s)


def source_items(code: str) -> tuple[set[str], set[str]]:
    """Calls (``.name(`` and ``new Name(``) and string literals in Java source (the decompiler's output)."""
    code = re.sub(r"(?m)^\s*(?://|/?\*).*$", "", code or "")
    code = re.sub(r"@[A-Za-z_$][\w$.]*\s*\(", "(", code)           # annotations are not calls
    # an inner class's constructor declaration ("public Outer.Inner(Args a) {") is not a call either
    code = re.sub(r"(?m)^(\s*(?:(?:public|protected|private|static|final|synchronized)\s+)*)"
                  r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+\s*\((?=[^;]*\)\s*(?:throws[^{;]*)?\{)", r"\1(", code)
    news = re.findall(r"\bnew\s+([A-Za-z_$][\w$.]*)\s*(?:<[^()]*?>)?\s*\(", code)
    # "new Outer.Inner(" is a constructor, not a call of Inner: taken out before the calls are read
    rest = re.sub(r"\bnew\s+[A-Za-z_$][\w$.]*\s*(?:<[^()]*?>)?\s*\(", "(", code)
    calls = {f"call {m}" for m in re.findall(r"\.\s*([A-Za-z_$][\w$]*)\s*\(", rest)}
    # string concatenation: a decompiler writes a StringBuilder now and then, the own reader never lists it
    calls |= {f"new {m.rsplit('.', 1)[-1]}" for m in news if m.rsplit(".", 1)[-1] not in ("StringBuilder", "StringBuffer")}
    strings = {f"string {_unescape(m)}" for m in re.findall(r'"((?:[^"\\\n]|\\.)*)"', code) if m}
    return calls, strings


def own_items(res: dict[str, Any]) -> tuple[set[str], set[str]]:
    calls = set()
    for c in res.get("calls") or []:
        owner, _, name = c["call"].rpartition(".")
        if name == "<init>":
            short = owner.rsplit(".", 1)[-1].rsplit("$", 1)[-1]
            if not owner.endswith(("StringBuilder", "StringBuffer")) and not short.isdigit():
                calls.add(f"new {short}")                    # (an anonymous class Outer$1 has no name in source)
        else:
            calls.add(f"call {name}")
    return calls, {f"string {s}" for s in res.get("strings") or [] if s}


def compare(source: str, res: dict[str, Any]) -> dict[str, Any]:
    """The decompiler's source against the own reader: calls and strings only in one or the other."""
    c1, s1 = source_items(source)
    c2, s2 = own_items(res)
    # super() / this() calls and the class's own constructors are never written as "new X(" there
    a, b = c1 | s1, c2 | s2
    return {"both": sorted(a & b)[:500], "only_kuna": sorted(a - b)[:500], "only_docutracex": sorted(b - a)[:500]}


def summary_line(res: dict[str, Any]) -> str:
    kinds = sorted({b["kind"] for b in res.get("behaviours") or []})
    return (f"{res.get('class', '?')} (Java {res.get('java', '?')}): {len(res.get('methods') or [])} method(s), "
            f"{len(res.get('calls') or [])} call(s), {len(res.get('strings') or [])} string(s)"
            + (f"; {', '.join(kinds)}" if kinds else ""))


def to_json(res: dict[str, Any]) -> str:
    return json.dumps(res, ensure_ascii=False)
