#!/usr/bin/env bash
# VulnFlow v0.2 end-to-end demo (record: asciinema rec -c scripts/demo.sh; render: scripts/cast2mp4.py).
#   find a target -> brief -> hunt (all analysers + code map) -> investigate -> prove -> disclose
set -euo pipefail
cd "$(dirname "$0")/.."
VF="${VF:-.venv/bin/vulnflow}"
say() { printf '\n\033[1;38;2;187;154;247m### %s\033[0m\n' "$*"; sleep "${PAUSE:-1.5}"; }
rm -rf .vulnflow/vulnflow.db .vulnflow/pocs .vulnflow/advisories .vulnflow/outbox .vulnflow/runs .vulnflow/audit.log

say "0. Tooling: which analysers are ready (local binary or pinned Docker image)"
$VF doctor

say "1. Find a target: projects whose past advisories say 'look here again' (OSV + downloads + Scorecard + GitHub)"
$VF discover --limit 8 --details 1 -c path-traversal -c command-injection -c deserialisation

say "2. Brief: what was fixed before, and which files the security fixes touched (hot files)"
$VF brief onnx -n 6

say "3. Scope guard: only listed source-code targets, never running services"
$VF hunt someone-elses-project || true

say "4. Hunt: 6 analysers + the code map in parallel -> unique findings categorised as sink/source/entry point/..."
$VF hunt tinyarchive --tools semgrep,bandit,sonarqube,osv-scanner,trivy,gitleaks --show 6

say "5. Investigate one finding: entry point -> source -> path -> sink, the code, and why it ranks first"
ID22=$($VF findings tinyarchive --cwe CWE-22 --flows --ids -n 1)
$VF show "$ID22"

say "6. Prove: confirm, canary PoC, run 3x in the no-network sandbox, then against the fixed release"
$VF triage "$ID22" confirmed
$VF poc "$ID22"
$VF verify "$ID22"
$VF verify "$ID22" --against tinyarchive-fixed --runs 1

say "7. Disclose: OSV advisory with CVSS 3.1, disclosure case, drafted (never sent) report"
$VF advisory "$ID22" --fixed 1.1
ADV=$(ls .vulnflow/advisories/*.json | head -1 | xargs basename | sed 's/.json$//')
$VF case open "$ADV"
$VF case move "CASE-$ADV" reported --note "sent via GitHub private vulnerability reporting"
$VF case draft "CASE-$ADV"
$VF case status

say "Everything above is in the audit log; 'vulnflow explore tinyarchive' opens the full-screen explorer"
tail -n 3 .vulnflow/audit.log | cut -c1-180
