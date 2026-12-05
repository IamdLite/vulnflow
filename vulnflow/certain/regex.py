"""Python regular expressions as Z3 regular languages, for the subset validators use.

Backreferences, look-arounds and conditionals are not translated: a check that uses them cannot be modelled,
so the path is not reported (under-approximation). Character classes are ASCII.
"""
from __future__ import annotations

import re

import z3

from .symbolic import ANY, DIGIT, LOWER, UPPER, WS

try:                                   # Python 3.11+
    from re import _constants as C  # type: ignore[attr-defined]
    from re import _parser as P  # type: ignore[attr-defined]
except ImportError:                    # pragma: no cover
    import sre_constants as C  # type: ignore[no-redef]
    import sre_parse as P  # type: ignore[no-redef]


class Unsupported(Exception):
    pass


def _ch(code: int, icase: bool):
    c = chr(code)
    if icase and c.lower() != c.upper():
        return z3.Union(z3.Re(c.lower()), z3.Re(c.upper()))
    return z3.Re(c)


_CATEGORY = {
    C.CATEGORY_DIGIT: DIGIT,
    C.CATEGORY_WORD: z3.Union(LOWER, UPPER, DIGIT, z3.Re("_")),
    C.CATEGORY_SPACE: z3.Union(*[z3.Re(c) for c in WS]),
}


def _neg(r):
    return z3.Intersect(ANY, z3.Complement(r))


def _category(cat):
    if cat in _CATEGORY:
        return _CATEGORY[cat]
    for pos, neg in ((C.CATEGORY_NOT_DIGIT, C.CATEGORY_DIGIT), (C.CATEGORY_NOT_WORD, C.CATEGORY_WORD),
                     (C.CATEGORY_NOT_SPACE, C.CATEGORY_SPACE)):
        if cat == pos:
            return _neg(_CATEGORY[neg])
    raise Unsupported(str(cat))


def _in(items, icase: bool):
    negate = False
    alts = []
    for op, av in items:
        if op is C.NEGATE:
            negate = True
        elif op is C.LITERAL:
            alts.append(_ch(av, icase))
        elif op is C.RANGE:
            lo, hi = av
            alts.append(z3.Range(chr(lo), chr(hi)))
            if icase:
                for a, b in ((lo, hi),):
                    if chr(a).isalpha() and chr(b).isalpha():
                        alts.append(z3.Range(chr(a).swapcase(), chr(b).swapcase()))
        elif op is C.CATEGORY:
            alts.append(_category(av))
        else:
            raise Unsupported(str(op))
    r = alts[0] if len(alts) == 1 else z3.Union(*alts)
    return _neg(r) if negate else r


def _seq(items, icase: bool):
    parts = []
    for op, av in items:
        if op is C.LITERAL:
            parts.append(_ch(av, icase))
        elif op is C.NOT_LITERAL:
            parts.append(_neg(_ch(av, icase)))
        elif op is C.ANY:
            parts.append(_neg(z3.Re("\n")))
        elif op is C.IN:
            parts.append(_in(av, icase))
        elif op is C.SUBPATTERN:
            add_flags, del_flags, sub = av[1], av[2], av[3]
            parts.append(_seq(sub, (icase or bool(add_flags & re.I)) and not (del_flags & re.I)))
        elif op is C.BRANCH:
            parts.append(z3.Union(*[_seq(b, icase) for b in av[1]]))
        elif op in (C.MAX_REPEAT, C.MIN_REPEAT, getattr(C, "POSSESSIVE_REPEAT", None)):
            lo, hi, sub = av
            r = _seq(sub, icase)
            if hi == C.MAXREPEAT:
                parts.append(z3.Star(r) if lo == 0 else (z3.Plus(r) if lo == 1 else z3.Concat(z3.Loop(r, lo, lo), z3.Star(r))))
            elif lo == 0 and hi == 1:
                parts.append(z3.Option(r))
            else:
                parts.append(z3.Loop(r, lo, hi))
        elif op is C.AT:
            if av in (C.AT_BEGINNING, C.AT_BEGINNING_STRING, C.AT_END, C.AT_END_STRING):
                parts.append(("anchor", av))
            else:
                raise Unsupported(str(av))
        else:
            raise Unsupported(str(op))
    return _join(parts)


def _join(parts):
    if any(isinstance(p, tuple) for p in parts):
        # anchors inside the pattern: only leading ^ and trailing $ are supported
        if parts and isinstance(parts[0], tuple) and parts[0][1] in (C.AT_BEGINNING, C.AT_BEGINNING_STRING):
            parts = parts[1:]
        if parts and isinstance(parts[-1], tuple) and parts[-1][1] in (C.AT_END, C.AT_END_STRING):
            parts = parts[:-1]
        if any(isinstance(p, tuple) for p in parts):
            raise Unsupported("anchor inside the pattern")
    if not parts:
        return z3.Re("")
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


def compile_re(pattern: str, flags: int = 0):
    """(regex, anchored_start, anchored_end) or raise Unsupported."""
    if isinstance(pattern, bytes):
        pattern = pattern.decode("latin-1")
    tree = P.parse(pattern, flags)
    items = list(tree)
    icase = bool(flags & re.I) or bool(getattr(tree.state, "flags", 0) & re.I)
    start = bool(items) and items[0][0] is C.AT and items[0][1] in (C.AT_BEGINNING, C.AT_BEGINNING_STRING)
    end = bool(items) and items[-1][0] is C.AT and items[-1][1] in (C.AT_END, C.AT_END_STRING)
    return _seq(items, icase), start, end


def matches(z, pattern: str, flags: int = 0, how: str = "match"):
    """Z3 Bool: re.<how>(pattern, z) finds a match (how: match | fullmatch | search). None when unsupported."""
    try:
        r, start, end = compile_re(pattern, flags)
    except (Unsupported, re.error, ValueError, TypeError, z3.Z3Exception, RecursionError):
        return None
    if how == "fullmatch" or (start and end) or (how == "match" and end):
        lang = r
    elif how == "match" or start:
        lang = z3.Concat(r, z3.Star(ANY))
    elif end:
        lang = z3.Concat(z3.Star(ANY), r)
    else:
        lang = z3.Concat(z3.Star(ANY), r, z3.Star(ANY))
    return z3.InRe(z, lang)


def sub_removes(pattern: str, flags: int = 0):
    """re.sub(pattern, '', s) cannot be modelled in general; only single-character classes are (returned as a
    regex of the characters that are removed), else None."""
    try:
        tree = list(P.parse(pattern, flags))
    except (re.error, ValueError, TypeError):
        return None
    if len(tree) == 1 and tree[0][0] in (C.IN, C.LITERAL):
        try:
            return _seq(tree, bool(flags & re.I))
        except Unsupported:
            return None
    if len(tree) == 1 and tree[0][0] is C.MAX_REPEAT and tree[0][1][2] and len(tree[0][1][2]) == 1 \
            and tree[0][1][2][0][0] in (C.IN, C.LITERAL):
        try:
            return _seq(list(tree[0][1][2]), bool(flags & re.I))
        except Unsupported:
            return None
    return None
