"""What to check by hand: review questions per family, and how often each module was right on the tuning cases."""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

RECORD = Path(__file__).parent.parent / "data" / "track_record.json"

QUESTIONS = {
    "xxe": ("Can a user, a peer or a downloaded file supply the document?", "Are external entities, DTD loading and network access all off in the parser that is really used?",
            "Are XInclude, XSLT and schema imports handled by the same parser?"),
    "ssrf": ("Who chooses the URL or host: the caller, a request, a stored record?", "Is the check repeated after redirects and after DNS resolution?",
             "Are loopback, link-local, IPv6, decimal and 0.0.0.0 forms refused, and schemes other than http(s)?"),
    "code": ("Which input reaches the evaluator, and does the documentation call that input trusted?", "Does a sandbox or an empty __builtins__ stand in between, and does it stop attribute access?"),
    "deserialise": ("Where do the bytes come from: network, cache, upload, model hub, shared file?", "Is there an integrity check (signature) before loading, and who holds the key?",
                    "Does the documentation already tell users that the file must be trusted? Then maintainers may not accept it as a vulnerability."),
    "command": ("Which part of the command line can the attacker set?", "Is a shell involved? If not: can the value start with '-', and is '--' used?", "Which options of that program run other programs or write files?"),
    "sql": ("Is the value an identifier, a keyword (ASC/DESC), or a literal? Only literals can be bound.", "Is there an allow-list for identifiers?", "Is the path reachable by a less privileged user?"),
    "path": ("Who chooses the name: a request, an archive, a header, an object store?", "What happens with '..', an absolute path, a backslash, a null byte, percent-encoding, a symbolic link?",
             "Is the result compared with the real (resolved) base directory, by path component?"),
    "xss": ("Is the text displayed in a browser, and for whom?", "Is autoescape on for this template or response type?", "Which context is it: text, attribute, URL, script, style?"),
    "redirect": ("Is the target taken from the request?", "How does the check treat '//host', '/\\\\host', control characters, 'user@host', 'javascript:' and a missing scheme?",
                 "Do browsers parse the URL like the checking code?"),
    "redos": ("How long may the input be, and is it limited before matching?", "Does the matching time grow faster than the input? Measure it in the sandbox with growing lengths.",
              "Does the code run in a server process that other users share?"),
    "dos": ("Which size or count does the sender choose?", "Is there a limit in the framework in front of it?", "Is the project's policy to treat resource exhaustion as a vulnerability?"),
    "auth": ("Is a check applied elsewhere (middleware, router, decorator on the class)?", "What can an anonymous caller do with this route?"),
    "pollution": ("Do the keys come from outside?", "Are names that start with an underscore refused at every level?", "Which attribute would change the behaviour of the program?"),
    "guard": ("What does the check accept that the code after it interprets differently?", "Is the value normalised (decoded, resolved, lower-cased) before or after the check?",
              "Which caller reaches the dangerous operation without passing the check?", "Were earlier advisories fixed by changing exactly this check? Then look for what the fix forgot."),
    "template": ("Does the variable contain text a user controls?", "Is it already sanitised in the view?"),
    "prototype-pollution": ("Do the keys come from outside (JSON.parse, a query string, a config file, a dotted path)?",
                            "Are __proto__, constructor and prototype refused at every level, or is the target created with Object.create(null)?",
                            "Which property on Object.prototype would change the program (isAdmin, shell, env, template options)?"),
}


def questions(rule: str) -> tuple:
    parts = rule.split("/")
    fam = parts[1] if len(parts) > 1 else ""
    if parts[0] == "template":
        fam = "template"
    return QUESTIONS.get(fam, ())


@lru_cache(maxsize=1)
def records() -> dict:
    try:
        return json.loads(RECORD.read_text())
    except (OSError, ValueError):
        return {"cases": 0, "modules": {}}


def record(rule: str) -> tuple[int, int, int] | None:
    """(reports, projects with a report, CVEs found) on the tuning cases; None when it never reported anything."""
    r = records()["modules"].get(rule)
    return tuple(r) if r else None


def precise(rule: str, least: float = 0.1) -> bool:
    """Modules that found the CVE in at least `least` of the projects in which they reported something (and did so twice)."""
    r = record(rule)
    return bool(r) and r[2] >= 2 and r[2] / r[1] >= least
