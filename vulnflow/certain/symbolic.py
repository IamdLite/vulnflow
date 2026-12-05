"""Values, solver helpers and attack properties for the certain-mode engine.

Attacker data is a Z3 string. Everything else is concrete, an *environment* value (configuration, the file
system: chosen by the deployment, not the attacker) or *unknown*. The engine is under-approximate: an operation
it cannot model never invents a bug -- a tainted value that passes through it is dropped, and a check on
attacker data that it cannot model stops the path.
"""
from __future__ import annotations

import itertools
from dataclasses import dataclass, field, replace
from typing import Any

import z3
import z3.z3core as _core

TIMEOUT_MS = 2000
_ids = itertools.count()


# --------------------------------------------------------------------------- values
@dataclass
class Val:
    """kind: str | int | bool | none | list | dict | obj | unknown | func | module."""
    kind: str
    z: Any = None                          # Z3 expression (str/int/bool kinds) when symbolic
    conc: Any = None                       # concrete Python value when known (z is None)
    taint: frozenset = frozenset()         # sources that reach this value ("param:name", "request:args.next", ...)
    esc: Any = None                        # str: Z3 Bool "this path leaves the directory it was joined to"
    parts: tuple | None = None             # str: (("c", text) | ("t", z3) | ("e", None), ...) how it was assembled
    opaque: bool = False                   # str: tainted, but the text is not modelled (normpath, realpath ...)
    items: list | None = None              # list: element values when known
    elem: "Val | None" = None              # list/iterable: one symbolic element when the elements are unknown
    attrs: dict = field(default_factory=dict)
    name: str = ""                         # obj/module/func: what it is (dotted name, object kind)
    ref: Any = None                        # func: (module index entry, ast node, owner class)
    pathlike: bool = False                 # str built by pathlib

    @property
    def tainted(self) -> bool:
        return bool(self.taint)

    @property
    def is_str(self) -> bool:
        return self.kind == "str"


def conc(v: Any) -> Val:
    if isinstance(v, bytes):
        v = v.decode("latin-1")
    if isinstance(v, bool):
        return Val("bool", conc=v)
    if isinstance(v, int):
        return Val("int", conc=v)
    if isinstance(v, str):
        return Val("str", conc=v, parts=(("c", v),))
    if v is None:
        return Val("none", conc=None)
    if isinstance(v, (list, tuple, set, frozenset)):
        return Val("list", items=[conc(x) for x in v])
    return Val("unknown")


def unknown(taint: frozenset = frozenset()) -> Val:
    return Val("unknown", taint=taint)


def source(label: str, attrs_from: str = "") -> Val:
    """A fresh attacker-controlled string (also usable as an object whose attributes are attacker data)."""
    z = z3.String(f"in:{label}")
    return Val("str", z=z, taint=frozenset({label}), parts=(("t", z),), esc=z3.BoolVal(False), name=label)


def fresh_env(label: str = "env") -> Val:
    """A string the deployment chooses (a base directory, a configured host): free, but not the attacker's."""
    return Val("str", z=z3.String(f"env:{label}:{next(_ids)}"), parts=(("e", None),))


def zstr(v: Val):
    """The Z3 string of a str value (concrete or symbolic), or None."""
    if v.kind != "str" or v.opaque:
        return None
    if v.z is not None:
        return v.z
    if isinstance(v.conc, str):
        return z3.StringVal(v.conc)
    return None


def zint(v: Val):
    if v.kind == "int":
        return v.z if v.z is not None else (z3.IntVal(v.conc) if isinstance(v.conc, int) else None)
    if v.kind == "bool" and v.z is None and isinstance(v.conc, bool):
        return z3.IntVal(int(v.conc))
    return None


def sym_str(z, taint=frozenset(), parts=None, esc=None, pathlike=False) -> Val:
    return Val("str", z=z, taint=frozenset(taint), parts=parts, esc=esc, pathlike=pathlike)


def concat(a: Val, b: Val) -> Val:
    za, zb = zstr(a), zstr(b)
    taint = a.taint | b.taint
    if za is None or zb is None:
        if a.opaque or b.opaque:          # appending text to a resolved path keeps it outside its directory
            base = a if a.opaque else b
            return Val("str", taint=taint, opaque=True, esc=base.esc if base is a else None)
        return unknown(taint)
    if a.conc is not None and b.conc is not None and a.z is None and b.z is None:
        return conc(a.conc + b.conc)
    parts = (a.parts or (("e", None),)) + (b.parts or (("e", None),))
    esc = None
    if b.tainted and not a.tainted and _ends_with_sep(a):
        esc = z3.PrefixOf(z3.StringVal("../"), zb)
    elif a.esc is not None and not b.tainted:
        esc = a.esc                         # base/../x + ".txt" is still outside the base
    return sym_str(z3.Concat(za, zb), taint, _merge(parts), esc)


def _ends_with_sep(v: Val) -> bool:
    if isinstance(v.conc, str):
        return v.conc.endswith("/")
    if v.parts and v.parts[-1][0] == "c":
        return v.parts[-1][1].endswith("/")
    return False


def _merge(parts: tuple) -> tuple:
    out: list = []
    for p in parts:
        if out and p[0] == "c" and out[-1][0] == "c":
            out[-1] = ("c", out[-1][1] + p[1])
        else:
            out.append(p)
    return tuple(out)


def replace_all(s, a, b):
    ctx = s.ctx
    return z3.SeqRef(_core.Z3_mk_seq_replace_all(ctx.ref(), s.as_ast(), a.as_ast(), b.as_ast()), ctx)


def tainted_in(v: Val, taint=None) -> Val:
    """Copy of v whose taint is replaced (used when a model keeps the text but changes nothing else)."""
    return replace(v, taint=frozenset(taint if taint is not None else v.taint))


# --------------------------------------------------------------------------- character classes
def chars(s: str):
    return z3.Union(*[z3.Re(c) for c in s]) if len(s) > 1 else z3.Re(s)


def only(z, re_cls):
    """z consists only of characters of re_cls (an under-approximating assumption a model can make)."""
    return z3.InRe(z, z3.Star(re_cls))


def no_char(z, s: str):
    return z3.And(*[z3.Not(z3.Contains(z, z3.StringVal(c))) for c in s])


LOWER = z3.Range("a", "z")
UPPER = z3.Range("A", "Z")
DIGIT = z3.Range("0", "9")
WORD = z3.Union(LOWER, UPPER, DIGIT, z3.Re("_"))
WS = " \t\n\r\x0b\x0c"
ANY = z3.AllChar(z3.ReSort(z3.StringSort()))


# --------------------------------------------------------------------------- solving
@dataclass
class Model:
    values: dict[str, str]                  # source label -> witness text
    env: dict[str, str]


PRINTABLE = z3.Range(" ", "~")


def inputs(constraints: list) -> list:
    """The attacker-input string constants that occur in the constraints."""
    out, stack, seen = {}, [c for c in constraints if z3.is_expr(c)], set()
    while stack:
        x = stack.pop()
        if x.get_id() in seen:
            continue
        seen.add(x.get_id())
        if z3.is_const(x) and x.decl().kind() == z3.Z3_OP_UNINTERPRETED and z3.is_string(x):
            out[x.decl().name()] = x
        stack.extend(x.children())
    return [v for k, v in out.items() if k.startswith(("in:", "env:"))]


def solve(constraints: list, timeout_ms: int = TIMEOUT_MS) -> Model | None:
    """A witness: printable, short inputs first (64 characters), then any length."""
    vs = inputs(constraints)
    tidy = [z3.InRe(v, z3.Star(PRINTABLE)) for v in vs]
    # a deployment's directories and hosts are ordinary: non-empty, no "..", no doubled or trailing slash
    tidy += [z3.And(z3.Length(v) > 0, z3.Not(z3.Contains(v, z3.StringVal(".."))), z3.Not(z3.Contains(v, z3.StringVal("//"))),
                    z3.Not(z3.SuffixOf(z3.StringVal("/"), v)))
             for v in vs if v.decl().name().startswith("env:")]
    for extra in ([z3.Length(v) <= 64 for v in vs], []):
        s = z3.Solver()
        s.set(timeout=timeout_ms)
        for c in constraints + tidy + extra:
            s.add(c)
        try:
            r = s.check()
        except z3.Z3Exception:
            return None
        if r == z3.sat:
            break
        if r == z3.unsat and not extra:
            return None
    else:
        return None
    if r != z3.sat:
        return None
    m = s.model()
    vals, env = {}, {}
    for d in m.decls():
        name = d.name()
        v = m.eval(d(), model_completion=True) if d.arity() == 0 else m[d]
        v = z3.simplify(v)
        text = v.as_string() if z3.is_string_value(v) else str(v)
        if name.startswith("in:"):
            vals[name[3:]] = text
        elif name.startswith("env:"):
            env[name.split(":")[1]] = text
    return Model(vals, env)


def feasible(constraints: list, timeout_ms: int = 600) -> bool:
    """Quick pruning check: unknown counts as feasible (only a proven contradiction removes a path)."""
    s = z3.Solver()
    s.set(timeout=timeout_ms)
    for c in constraints:
        s.add(c)
    try:
        return s.check() != z3.unsat
    except z3.Z3Exception:
        return True


# --------------------------------------------------------------------------- attack properties
CANARY_HOST = "vf-canary.example"


def quote_state(prefix: str) -> str:
    """The quote a tainted value lands inside, given the literal text before it ('' when outside quotes)."""
    q = ""
    i = 0
    while i < len(prefix):
        ch = prefix[i]
        if ch == "\\" and q != "'":
            i += 2
            continue
        if q:
            if ch == q:
                q = ""
        elif ch in "'\"":
            q = ch
        i += 1
    return q


def tainted_part(v: Val):
    """(literal text before the first attacker part, that part's Z3 expression); None if not assembled visibly."""
    if not v.tainted or v.opaque:
        return None
    if not v.parts:
        return ("", v.z) if v.z is not None else None
    before = ""
    for kind, x in v.parts:
        if kind == "c":
            before += x
        elif kind == "t":
            return before, x
        # environment parts are assumed to contain no quote characters
    return None


def injection(v: Val, lang: str):
    """Z3 condition: the attacker part breaks out of its context in `lang` (sh, sql, py, html, tmpl)."""
    tp = tainted_part(v)
    if tp is None:
        return None
    before, t = tp
    if not z3.is_expr(t):
        return None
    q = quote_state(before)
    payload = {
        "sh": q + ";vf_canary;" + ("#" if q else ""),
        "sql": q + " or 1=1-- ",
        "py": (q + "+vf_canary()+" + q) if q else "vf_canary()",
        "html": (q + "><vf-xss>") if q else "<vf-xss>",
        "tmpl": "{{vf_canary}}",
    }[lang]
    return z3.Contains(t, z3.StringVal(payload))


def host_control(v: Val):
    z = zstr(v)
    if z is None or not v.tainted:
        return None
    return z3.Or(*[z3.PrefixOf(z3.StringVal(p + CANARY_HOST + "/"), z)
                   for p in ("http://", "https://")], z3.PrefixOf(z3.StringVal("//" + CANARY_HOST + "/"), z))


def redirect_away(v: Val):
    z = zstr(v)
    if z is None or not v.tainted:
        return None
    return z3.Or(*[z3.PrefixOf(z3.StringVal(p + CANARY_HOST), z) for p in ("//", "http://", "https://", "/\\")])


def any_data(v: Val):
    """Deserialisation: any attacker bytes are a payload; it is enough that they arrive unchanged."""
    if not v.tainted or v.opaque or v.kind not in ("str", "unknown"):
        return None
    z = zstr(v)
    if z is None:
        return None
    return z3.Length(z) >= 0
