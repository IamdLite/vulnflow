"""Regular expressions of a project and the repeated texts ("pumps") that could make each one slow. Nothing is matched here."""
from __future__ import annotations

import ast
import re
import warnings

from ..modules import Ctx
from ..modules.python_dos import RE_FUNCS, SINGLE, _charset, _const_text, _first, _unbounded, _unwrap, sre, sre_parse

PREFER = "a0 x-_./,;:=\"'<\t\n"
NEVER = "\x00"


def _pick(chars: set[str], k: int = 1) -> list[str]:
    out = [c for c in PREFER if c in chars]
    out += sorted(c for c in chars if c not in out)
    return out[:k]


def sample(seq, depth: int = 0) -> str:
    """A short text the sequence matches (approximately: look-arounds and back-references are ignored)."""
    out = ""
    if depth > 8:
        return out
    for op, av in seq:
        if op in SINGLE:
            c = _pick(_charset([(op, av)]))
            out += chr(av) if op is sre.LITERAL else c[0] if c else ""
        elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT) or str(op) == "POSSESSIVE_REPEAT":
            out += sample(av[2], depth + 1) * min(av[0], 64)
        elif op is sre.SUBPATTERN:
            out += sample(av[3], depth + 1)
        elif op is sre.BRANCH:
            out += min((sample(b, depth + 1) for b in av[1]), key=len, default="")
        elif str(op) == "ATOMIC_GROUP":
            out += sample(av, depth + 1)
    return out


def pumps(pattern: str, flags: int = 0, limit: int = 70) -> list[tuple[str, str, str]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = sre_parse.parse(pattern, flags)
    except Exception:
        return []
    out: list[tuple[str, str, str]] = []
    seen = set()

    def add(pre, pump):
        if pump and (pre, pump) not in seen and len(pre) < 300 and len(pump) < 60:
            seen.add((pre, pump))
            for suf in (NEVER, "", "\n!"):
                out.append((pre, pump, suf))

    def walk(seq, pre):
        seq = list(seq)
        for i, (op, av) in enumerate(seq):
            here = pre + sample(seq[:i])
            if _unbounded(op, av):
                body = _first(av[2])
                later = [_first(a[2]) for o, a in seq[i + 1:] if _unbounded(o, a)]
                chars = []
                for l in later:
                    chars += _pick(body & l, 2)
                for o, a in _unwrap(av[2]):
                    if _unbounded(o, a):
                        chars += _pick(_first(a[2]), 2)
                chars += _pick(body, 2)
                one = sample(av[2]) or (sample(list(_unwrap(av[2])[0][1][2])) if av[2] and _unbounded(*_unwrap(av[2])[0]) else "")
                for c in dict.fromkeys([*chars, one]):
                    add(here, c)
                    if here and not i and not pre:
                        add("", c)
                if here:
                    add("", here)                     # "<!--<!--<!--": every start position scans to the end
                    if one:
                        add("", here + one)
                for o, a in _unwrap(av[2]):
                    if o is sre.BRANCH:
                        for b in a[1][:4]:
                            add(here, sample(b))
                walk(av[2], here)
            elif op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
                walk(av[2], here)
            elif op is sre.SUBPATTERN:
                walk(av[3], here)
            elif op is sre.BRANCH:
                for b in av[1]:
                    walk(b, here)
            elif op in (sre.ASSERT, sre.ASSERT_NOT):
                walk(av[1], here)
    walk(tree, "")
    return out[:limit]


def flag_bits(text: str) -> int:
    f = 0
    for name, bit in (("VERBOSE", re.X), ("X", re.X), ("IGNORECASE", re.I), ("I", re.I), ("DOTALL", re.S), ("S", re.S), ("MULTILINE", re.M), ("M", re.M), ("ASCII", re.A)):
        if re.search(r"\bre\.%s\b" % name, text):
            f |= bit
    return int(f)


def method_of(ctx: Ctx, call: ast.Call) -> str:
    """How a compiled pattern is used in its file (`NAME.match(...)`)."""
    last = ctx.name(call.func).split(".")[-1]
    if last != "compile":
        return last
    par = ctx.parent.get(call)
    if isinstance(par, ast.Attribute):
        return par.attr
    name = ""
    if isinstance(par, ast.Assign) and par.targets:
        t = par.targets[0]
        name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
    used = set(re.findall(r"\b%s\.(match|fullmatch|search|sub|subn|findall|finditer|split)\b" % re.escape(name), ctx.text)) if name else set()
    return next((m for m in ("search", "findall", "finditer", "sub", "subn", "split", "match", "fullmatch") if m in used), "match")


def patterns(ctx: Ctx) -> list[dict]:
    out = []
    for c in ctx.calls:
        if ctx.name(c.func) not in RE_FUNCS or not c.args:
            continue
        a = c.args[0]
        if isinstance(a, ast.Name):
            vals = ctx.values_of(a.id, ctx.func_of(c)) or ([ctx.consts[a.id]] if a.id in ctx.consts else [])
            a = vals[0] if vals else a
        text = a.value if isinstance(a, ast.Constant) and isinstance(a.value, str) else _const_text(ctx, a)
        if not 4 <= len(text) <= 6000 or not re.search(r"[*+]|,\}|\{\d\d", text):
            continue
        out.append({"line": c.lineno, "pattern": text, "flags": flag_bits(" ".join(ast.unparse(x) for x in [*c.args[1:], *[k.value for k in c.keywords]])),
                    "method": {"subn": "sub"}.get(method_of(ctx, c), method_of(ctx, c)), "node": c})
    return out
