"""JavaScript / TypeScript detector modules (tree-sitter): the npm bug classes that have no dangerous call to find.

* prototype pollution in recursive merges and path setters that never compare the key with ``__proto__``;
* containment checks ``resolved.startsWith(root)`` without a separator (``/srv/app`` accepts ``/srv/app-secret``);
* regular expressions with nested or adjacent quantifiers (ReDoS, the same analysis as python/redos);
* ``child_process.exec`` with a command string built from values (the shell parses it).

They need the optional tree-sitter grammars (``pip install vulnflow[js]``); without them they report nothing.
"""
from __future__ import annotations

import re

from . import Ctx, detector, hit

JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
FUNCS = {"function_declaration", "function_expression", "function", "arrow_function", "method_definition",
         "generator_function_declaration", "generator_function"}
GUARD_KEYS = re.compile(r"""['"`](__proto__|constructor|prototype)['"`]|isPrototypePolluted|isUnsafeKey|isSafeKey|isPrototypeKey""")


def _tree(ctx: Ctx):
    if "js" not in ctx._dyn:
        try:
            from .. import jsmap
            ctx._dyn["js"] = jsmap.parse(ctx.text, ctx.rel).root_node if jsmap.available() else None
        except Exception:  # noqa: BLE001 -- a file the grammar cannot read is skipped
            ctx._dyn["js"] = None
    return ctx._dyn["js"]


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _t(node) -> str:
    return node.text.decode("utf-8", "replace") if node is not None else ""


def _line(node) -> int:
    return node.start_point[0] + 1


def _fname(fn) -> str:
    n = fn.child_by_field_name("name")
    if n is not None:
        return _t(n)
    p = fn.parent
    if p is not None and p.type == "variable_declarator":
        return _t(p.child_by_field_name("name"))
    if p is not None and p.type in ("assignment_expression", "pair"):
        left = p.child_by_field_name("left") or p.child_by_field_name("key")
        return _t(left).rsplit(".", 1)[-1]
    return ""


def _enclosing_names(fn) -> set[str]:
    out, p = set(), fn.parent
    while p is not None:
        if p.type in FUNCS:
            out.add(_fname(p))
        p = p.parent
    return out


def _functions(root):
    return [n for n in _walk(root) if n.type in FUNCS]


def _own(fn):
    """Nodes of a function, not of the functions nested in it."""
    stack = list(reversed(fn.children))
    while stack:
        n = stack.pop()
        yield n
        if n.type not in FUNCS:
            stack.extend(reversed(n.children))


# --------------------------------------------------------------------------- prototype pollution
@detector("js/prototype-pollution/merge", "Recursive merge or path setter without a __proto__ check", "CWE-1321", "high",
          "medium", kind="guard", suffixes=JS, refs=("CVE-2019-10744", "CVE-2020-8203", "CVE-2021-23440", "CVE-2022-24999"),
          bad=("function merge(t, s) {\n  for (const k in s) {\n    if (typeof s[k] === 'object') merge(t[k] = t[k] || {}, s[k]);\n"
               "    else t[k] = s[k];\n  }\n  return t;\n}\n",
               "function setPath(obj, path, value) {\n  const parts = path.split('.');\n  let cur = obj;\n"
               "  for (let i = 0; i < parts.length - 1; i++) {\n    cur = cur[parts[i]] = cur[parts[i]] || {};\n  }\n"
               "  cur[parts[parts.length - 1]] = value;\n}\n",
               "function assign(obj, keyPath, value) {\n  for (let i = 0; i < keyPath.length - 1; ++i) {\n"
               "    const key = keyPath[i];\n    if (!(key in obj)) obj[key] = {};\n    obj = obj[key];\n  }\n"
               "  obj[keyPath[keyPath.length - 1]] = value;\n}\n",
               "const utils = { extend(r, ...rest) {\n  rest.forEach(function (a) {\n    for (var x in a) r[x] = utils.extend(r[x], a[x]);\n"
               "  });\n  return r;\n} };\n"),
          good=("function merge(t, s) {\n  for (const k in s) {\n    if (k === '__proto__' || k === 'constructor') continue;\n"
                "    if (typeof s[k] === 'object') merge(t[k] = t[k] || {}, s[k]);\n    else t[k] = s[k];\n  }\n}\n",
                "function copy(t, s) {\n  for (const k in s) t[k] = s[k];\n  return t;\n}\n"))
def proto_merge(ctx: Ctx):
    """A merge that recurses into nested objects, or a setter that walks a dotted path, assigns ``target[key]`` with
    keys taken from the input. ``{"__proto__": {"isAdmin": true}}`` (from JSON.parse) or the path
    ``__proto__.isAdmin`` then writes to Object.prototype: every object in the process gets the property."""
    root = _tree(ctx)
    if root is None:
        return
    for fn in _functions(root):
        text = _t(fn)
        if GUARD_KEYS.search(text) or "Object.create(null)" in text and "__proto__" in text:
            continue
        name = _fname(fn)
        own = list(_own(fn))
        writes = [n for n in own if n.type == "assignment_expression"
                  and (left := n.child_by_field_name("left")) is not None and left.type == "subscript_expression"
                  and (idx := left.child_by_field_name("index")) is not None and idx.type in ("identifier", "subscript_expression",
                                                                                              "member_expression")]
        if not writes:
            continue
        loop_keys = set()
        for n in own:
            if n.type == "for_in_statement":
                loop_keys.add(_t(n.child_by_field_name("left")).split()[-1])
            elif n.type == "call_expression" and re.match(r"Object\.(keys|entries)\b", _t(n.child_by_field_name("function"))):
                loop_keys.add("*")
        names = {name} | _enclosing_names(fn)        # an anonymous callback inside merge() that calls merge()
        names.discard("")
        recursive = bool(names) and any(n.type == "call_expression"
                                        and _t(n.child_by_field_name("function")).rsplit(".", 1)[-1] in names for n in own)
        # path setter: cur = cur[k] (walks into the object) and a split path or a keys array parameter
        walks = any(n.type == "assignment_expression" and (r := n.child_by_field_name("right")) is not None
                    and _t(n.child_by_field_name("left")) and _t(r).startswith(_t(n.child_by_field_name("left")) + "[")
                    for n in own) or re.search(r"(\w+)\s*=\s*\1\[[^\]]+\]\s*(=|\|\||\?\?)", text)
        splits = re.search(r"\.split\(\s*(['\"]\.['\"]|/)", text) is not None
        loops = any(n.type in ("for_statement", "for_in_statement", "while_statement") for n in own)
        for w in writes:
            idx = _t(w.child_by_field_name("left").child_by_field_name("index"))
            if recursive and (idx in loop_keys or "*" in loop_keys):
                yield hit(_line(w), f"`{name}` copies keys of its input recursively with no `__proto__` / `constructor` check.")
                break
            if walks and (splits or loops):
                yield hit(_line(w), f"`{name or 'this function'}` walks a dotted path into an object and assigns with no "
                             "`__proto__` / `constructor` check.")
                break


# --------------------------------------------------------------------------- containment checks
ROOTISH = re.compile(r"(root|base|dir|folder|prefix|public|static|upload|allowed|safe)", re.I)


@detector("js/path/prefix-without-separator", "Containment check with startsWith and no path separator", "CWE-22", "high",
          "medium", kind="guard", suffixes=JS, refs=("CVE-2021-23382", "CVE-2022-29256", "CVE-2023-26136"),
          bad=("const path = require('path');\nfunction safe(root, name) {\n  const p = path.resolve(root, name);\n"
               "  if (!p.startsWith(root)) throw new Error('outside');\n  return p;\n}\n",),
          good=("const path = require('path');\nfunction safe(root, name) {\n  const p = path.resolve(root, name);\n"
                "  if (!p.startsWith(root + path.sep)) throw new Error('outside');\n  return p;\n}\n",
                "function isApi(url, prefix) {\n  return url.startsWith(prefix);\n}\n"))
def prefix_check(ctx: Ctx):
    """``resolved.startsWith(root)`` also accepts ``/srv/app-secret/x`` for the root ``/srv/app``: a sibling directory
    whose name starts with the root's name. The check needs ``root + path.sep`` (or ``path.relative``)."""
    root = _tree(ctx)
    if root is None:
        return
    for fn in _functions(root):
        text = _t(fn)
        if not re.search(r"path\.(resolve|join|normalize)|resolve\(|realpath", text):
            continue
        for n in _own(fn):
            if n.type != "call_expression":
                continue
            f = n.child_by_field_name("function")
            if f is None or f.type != "member_expression" or _t(f.child_by_field_name("property")) != "startsWith":
                continue
            args = [a for a in n.child_by_field_name("arguments").named_children]
            if len(args) != 1 or args[0].type not in ("identifier", "member_expression"):
                continue
            arg = _t(args[0])
            if not ROOTISH.search(arg) or re.search(rf"{re.escape(arg)}\s*=\s*[^;\n]*(path\.sep|['\"`]/['\"`]\s*;?$)", text, re.M):
                continue
            if re.search(rf"{re.escape(arg)}\s*\.\s*endsWith\(\s*(path\.sep|['\"]/['\"])", text):
                continue
            yield hit(_line(n), f"`{_t(n)[:70]}`: `{arg}` has no trailing separator, so `{arg}-other/...` passes too.")


# --------------------------------------------------------------------------- ReDoS
def _js_pattern(node) -> tuple[str, int]:
    if node.type == "regex":
        pat = _t(node.child_by_field_name("pattern"))
        flags = _t(node.child_by_field_name("flags"))
        return pat, (re.I if "i" in flags else 0)
    if node.type == "new_expression" and _t(node.child_by_field_name("constructor")) == "RegExp":
        args = node.child_by_field_name("arguments")
        a = args.named_children[0] if args is not None and args.named_children else None
        if a is not None and a.type == "string":
            return "".join(_t(c) for c in a.named_children if c.type in ("string_fragment", "escape_sequence")), 0
    return "", 0


@detector("js/redos/regex", "Regular expression with super-linear matching time", "CWE-1333", "medium", "medium",
          suffixes=JS, refs=("CVE-2017-16137", "CVE-2021-3777", "CVE-2022-25883"),
          bad=("const R = /^(a+)+$/;\n", "function f(s) { return /(\\w+\\s?)*:/.test(s); }\n"),
          good=("const R = /^[a-z]+$/;\n", "const R = new RegExp('(\\\\d+)-(\\\\d+)');\n"))
def js_redos(ctx: Ctx):
    """Nested or adjacent quantifiers over the same characters: a short crafted string keeps the event loop busy (the
    whole Node.js process stops answering)."""
    from .python_dos import analyse
    root = _tree(ctx)
    if root is None:
        return
    for n in _walk(root):
        if n.type not in ("regex", "new_expression"):
            continue
        pat, flags = _js_pattern(n)
        if len(pat) < 4:
            continue
        py = pat.replace("(?<", "(?P<").replace("(?P<=", "(?<=").replace("(?P<!", "(?<!")
        level, why = analyse(py, flags)
        if level in ("high", "medium"):
            yield hit(_line(n), f"`{pat[:50]}`: {why}.", "high" if level == "high" else "medium",
                      signals=["exponential"] if level == "high" else [])


# --------------------------------------------------------------------------- shell commands
@detector("js/command/exec-string", "Shell command string built from values", "CWE-78", "high", "medium", suffixes=JS,
          refs=("CVE-2021-23337", "CVE-2020-7646", "CVE-2022-24066"),
          bad=("const { exec } = require('child_process');\nfunction ping(host) {\n  exec(`ping -c1 ${host}`);\n}\n",
               "const { execSync } = require('child_process');\nfunction dhcp(iface) {\n  const cmd = 'nmcli dev show ' + iface;\n"
               "  return execSync(cmd).toString();\n}\n",
               "const cp = require('child_process');\nfunction run(f) { return cp.execSync('cat ' + f).toString(); }\n"),
          good=("const { execFile } = require('child_process');\nfunction ping(host) { execFile('ping', ['-c1', host]); }\n",
                "const { exec } = require('child_process');\nexec('git status');\n",
                "const { exec } = require('child_process');\nfunction st() {\n  const cmd = 'git status';\n  exec(cmd);\n}\n"))
def exec_string(ctx: Ctx):
    """``exec`` / ``execSync`` hand the string to ``/bin/sh``: a value containing ``;``, ``$( )`` or a backtick runs
    commands. ``execFile`` / ``spawn`` with an argument array do not use a shell."""
    if "child_process" not in ctx.text:
        return
    root = _tree(ctx)
    if root is None:
        return
    for n in _walk(root):
        if n.type != "call_expression":
            continue
        name = _t(n.child_by_field_name("function")).rsplit(".", 1)[-1]
        if name not in ("exec", "execSync"):
            continue
        args = n.child_by_field_name("arguments")
        a = args.named_children[0] if args is not None and args.named_children else None
        if a is None:
            continue
        if a.type == "identifier":            # the command was built into a variable first
            built = _built_value(n, _t(a))
            if built is not None:
                yield hit(_line(n), f"`{_t(n)[:70]}`: `{_t(a)}` is built from values ({_t(built)[:50]}) and parsed by the shell.")
            continue
        if a.type == "template_string" and any(c.type == "template_substitution" for c in a.named_children):
            yield hit(_line(n), f"`{_t(n)[:70]}`: values are substituted into a shell command.")
        elif a.type == "binary_expression" and any(c.type not in ("string", "template_string", "+") for c in a.children):
            yield hit(_line(n), f"`{_t(n)[:70]}`: the shell command is concatenated from values.")


def _dynamic(node) -> bool:
    if node is None:
        return False
    if node.type == "template_string":
        return any(c.type == "template_substitution" for c in node.named_children)
    if node.type == "binary_expression" and _t(node.child_by_field_name("operator")) == "+":
        return any(c.type not in ("string", "template_string") or _dynamic(c)
                   for c in (node.child_by_field_name("left"), node.child_by_field_name("right")))
    if node.type == "call_expression" and _t(node.child_by_field_name("function")).endswith(".join"):
        return True
    return False


def _built_value(call, var: str):
    """The value a variable passed to exec() was built from, if it is a template or concatenation with values."""
    scope = call.parent
    while scope is not None and scope.type not in FUNCS and scope.type != "program":
        scope = scope.parent
    if scope is None:
        return None
    for n in _walk(scope):
        if n.start_byte >= call.start_byte:
            continue
        if n.type == "variable_declarator" and _t(n.child_by_field_name("name")) == var and _dynamic(n.child_by_field_name("value")):
            return n.child_by_field_name("value")
        if n.type in ("assignment_expression", "augmented_assignment_expression") and _t(n.child_by_field_name("left")) == var:
            r = n.child_by_field_name("right")
            if n.type == "augmented_assignment_expression" and r is not None and r.type not in ("string",):
                return r
            if _dynamic(r):
                return r
    return None
