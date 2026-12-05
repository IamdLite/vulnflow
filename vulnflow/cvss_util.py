"""CVSS 3.1 scoring with the reference `cvss` library (RedHatProductSecurity/cvss).

VulnFlow only *suggests* a base vector per CWE for a library-type target; the researcher
must review it (attack vector and user interaction depend on how the library is used).
"""
from __future__ import annotations

from cvss import CVSS3

SUGGESTED = {
    # archive extraction: victim must open an attacker-supplied archive; integrity impact
    "CWE-22": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N",
    # command injection reachable when an application passes an untrusted name
    "CWE-78": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
    # unsafe YAML: arbitrary callables from a manifest an attacker controls
    "CWE-502": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CWE-89": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "CWE-95": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
}
DEFAULT = "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N"


def suggest(cwes: list[str]) -> str:
    return next((SUGGESTED[c] for c in cwes if c in SUGGESTED), DEFAULT)


def score(vector: str) -> dict:
    c = CVSS3(vector)
    base = float(c.base_score)
    return {"vector": c.clean_vector(), "base_score": base, "severity": c.severities()[0]}
