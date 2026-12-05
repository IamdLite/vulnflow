"""Template modules: server-side templates that switch escaping off."""
from __future__ import annotations

import re

from . import Ctx, detector, hit

SUF = (".html", ".htm", ".jinja", ".jinja2", ".j2", ".mako", ".tmpl", ".tpl", ".djhtml")


@detector("template/xss/unescaped", "Template variable inserted without escaping", "CWE-79", "medium", "medium", suffixes=SUF,
          bad=("<p>{{ comment|safe }}</p>", "<script>var q = '{{ q }}';</script>", "{% autoescape off %}{{ x }}{% endautoescape %}", "<p>${ c | n }</p>"),
          good=("<p>{{ comment }}</p>", "<script>var q = {{ q|tojson }};</script>"))
def unescaped(ctx: Ctx):
    """`|safe`, `autoescape off`, `| n`, raw tags, and variables inside <script> blocks."""
    in_script = False
    for i, line in enumerate(ctx.lines, 1):
        low = line.lower()
        if "<script" in low:
            in_script = True
        m = re.search(r"\{\{(?P<e>[^}]*)\|\s*(safe|safeseq|raw)\b[^}]*\}\}", line)
        if m and not re.search(r"tojson|json_script|escapejs|csrf|trans|_\(|url_for|form\.|field\.|hidden_tag", m.group("e")):
            yield hit(i, f"`{m.group(0)[:60]}` is inserted without escaping.", "medium")
        elif re.search(r"\{%-?\s*autoescape\s+(off|false)", low):
            yield hit(i, "Auto-escaping is off for this block.", "medium")
        elif re.search(r"\$\{[^}]*\|\s*n\s*\}", line) or re.search(r"\{%-?\s*raw\s+[^%]+%\}", line):
            yield hit(i, "Raw output expression.", "medium")
        elif in_script and re.search(r"\{\{(?![^}]*(tojson|escapejs|json|url_for|static|csrf|_\())[^}]*\}\}", line) and not low.strip().startswith("<script src"):
            yield hit(i, "A template variable inside a script block: HTML escaping does not protect JavaScript.", "low")
        if "</script" in low:
            in_script = False
