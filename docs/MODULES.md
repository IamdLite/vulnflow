# Writing a detector module

A module is one Python function that reads one parsed source file and reports lines. It never runs
the analysed code. VulnFlow 0.6 ships 56 modules of two kinds:

| kind | question | example |
|---|---|---|
| `sink` | does outside data reach a dangerous operation? | `python/deserialise/unsafe-load` |
| `guard` | is there a security check, and can it be bypassed? | `python/guard/url-validator` |

Most recent CVEs in mature projects are bypasses of an existing check, so guard modules matter for
finding something new.

## Minimal module

```python
# ~/.config/vulnflow/modules/flask_debug.py
from vulnflow.modules import Ctx, detector, hit

@detector("user/flask/debug", "Flask debugger switched on", "CWE-489", "high", "high",
          bad=("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",),
          good=("from flask import Flask\napp = Flask(__name__)\napp.run()\n",))
def flask_debug(ctx: Ctx):
    """Why this is dangerous: shown by `vulnflow modules info`."""
    if not ctx.imports("flask"):
        return
    for call in ctx.calls:
        if ctx.name(call.func).endswith(".run") and ctx.is_true(ctx.kw(call, "debug")):
            yield hit(call, "debug=True in app.run().")
```

```bash
vulnflow modules test user/flask/debug      # runs it on its own bad and good examples
vulnflow modules run TARGET user/flask/debug
vulnflow console                            # use user/flask/debug ; set TARGET ... ; run
```

`@detector(name, title, cwe, severity, confidence, kind="sink", suffixes=(".py",), refs=(), bad=(), good=(), default=True)`

* `bad` examples must be reported and `good` ones must not. Give at least one of each; write the
  `good` example so that it looks as much like the bad one as possible.
* `refs` are the CVEs that inspired the module.
* `default=False` is for noisy modules: they run only when they are named or with the pattern `all`.
* `suffixes` other than `.py` give you the text only (`ctx.lines`), not a syntax tree.

## What `ctx` offers

| | |
|---|---|
| `ctx.calls`, `ctx.funcs`, `ctx.classes`, `ctx.nodes[ast.X]` | nodes of the file |
| `ctx.name(node)` | full name with import aliases resolved: `np.load` gives `numpy.load` |
| `ctx.imports("flask", ...)` | does the file import one of these? |
| `ctx.arg(call, 0, "url")`, `ctx.kw(call, "shell")` | argument by position or keyword |
| `ctx.is_true(n)`, `ctx.is_false(n)` | literal True / False |
| `ctx.func_of(node)`, `ctx.func_text(f)`, `ctx.params(f)` | enclosing function, its text, its parameters |
| `ctx.dynamic(node, func)` | can the value change, i.e. is it not a literal? |
| `ctx.origin(node, call)` | `request`, `param`, `self` or `''`: where the value comes from inside the function |
| `ctx.built_string(node)` | the f-string, `%`, `+` or `.format()` expression that builds it |
| `hit(node, message, confidence, severity=, cwe=, signals=)` | report a line |

## Track record

`vulnflow modules list` shows `found/projects`: in how many tuning projects the module reported
something, and in how many of those the published CVE was among its reports. `10/100` means that one
project in ten was right at least once; it is not the share of correct lines, which is lower. The
figures come from the tuning cases (`vulnflow/data/track_record.json`), so they are optimistic.
`vulnflow sweep --precise` uses only the modules with at least two CVEs and a share of 10% or more.

## Review questions

`vulnflow show ID` and `modules info` list what to check by hand for each family
(`vulnflow/modules/knowledge.py`).

## Rules

1. Read only. No file access, network, subprocess or import of the analysed project in a module.
2. Modules are loaded from the package and from `~/.config/vulnflow/modules` only, never from the
   analysed project. Your own modules run with your rights: review what you copy there.
3. No payloads. A module says where to look; the proof is a canary PoC in the sandbox.
4. Check the noise before you keep a module: run it on a few large projects. A module that reports
   1,400 lines to find one bug is worse than none (`python/dos/unbounded` is off for that reason).
