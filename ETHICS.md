# Responsible use of VulnFlow

VulnFlow helps researchers find and *responsibly report* new vulnerabilities in open-source
software. Setting `policy_accepted: vulnflow-cvd-1.0` in `scope.yml` means you accept these rules:

1. **Source code only.** Analyse code you have checked out from a public repository or that you
   own. VulnFlow does not scan, probe or attack running services, and the scope guard rejects
   URLs that point to hosts, IP addresses or services.
2. **Explicit scope.** List every target in `scope.yml`. Every action is written to
   `.vulnflow/audit.log` together with your name.
3. **Harmless proofs.** A proof of concept shows impact with a canary (a marker file, a harmless
   function call) and nothing more. It never exfiltrates data, keeps no persistence, and does not
   spread. PoCs run only in the VulnFlow sandbox: no network, read-only root file system, non-root
   user, no capabilities, limited CPU/memory/PIDs and a timeout.
4. **Coordinated disclosure.** Report privately through the maintainers' channel
   (SECURITY.md, security.txt, GitHub private vulnerability reporting). The default embargo is
   90 days or until a fix is released. VulnFlow drafts reports and never sends or publishes
   anything by itself.
5. **No known issues as discoveries.** Findings that match a published advisory are marked
   `known` and cannot be turned into a new advisory. VulnFlow re-checks OSV.dev and GitHub at the
   end of every hunt and again before writing an advisory; when it cannot (offline), it says so
   and you must search by hand. A *variant* or *related* match is a hint, not a clearance: read
   the advisory before you report.
6. **Law and policies.** Follow the law where you live and the target project's security policy.
   If a project has no policy and does not answer, use a CNA of last resort (e.g. MITRE, GitHub)
   rather than publishing an exploit.

Tool files you add (`vulnflow-tools(5)`) run programs with your rights: add only analysers you
reviewed, keep them source-only (no scanners or fuzzers pointed at running services), pin
their versions, and leave `network: false` unless the tool truly needs it.

The project's PoC templates are limited to the weakness classes of the bundled lab target.
Contributions that add weaponised payloads will not be accepted.

## Target discovery and bug bounties

`vulnflow discover` and `vulnflow brief` read **public metadata only** (OSV.dev, PyPI, deps.dev,
GitHub). They never send a request to a project's own infrastructure. A shortlist is not
permission to test anything but the source code.

* **Source, not services.** A project being on the list means you may read and analyse its
  public source code in your own environment. It never means you may scan, fuzz or attack its
  website, demo instance, package registry account or users.
* **Bug bounty programmes have their own rules.** The bounty hints are pointers, not promises.
  Read the programme's scope and rules before you start, and report through the programme if
  the project is in one. Out-of-scope reports usually earn nothing and may break the rules.
* **One report per root cause.** Report variants of a known advisory as new issues only when
  the root cause or code path is different; say which advisory you started from.
* **Respect small projects.** Many maintainers are volunteers. Send a clear, reproducible report
  with the canary PoC and a suggested fix, and give them the embargo period.
* `vulnflow targets add` asks for confirmation before it clones a project and lists it in the
  scope file; the addition is written to the audit log.

## Fuzzing, benchmarks, reachability and AI triage (v0.4)

* **Fuzzing stays local.** `vulnflow fuzz` runs the target's *own library code* on inputs it
  generates, inside the sandbox (no network, read-only image, non-root, memory and time limits).
  It never sends anything to a running service. A crash found this way is a lead: check
  whether the project already fixed it (a newer release, the commit history) before reporting.
  Fuzzing found a hang in py7zr 0.20.0 that the maintainers had already fixed in 1.1.4: that
  is not a new CVE.
* **The benchmark uses already-fixed advisories** at the commit before their fix. It measures
  the tool; nothing found there is reportable.
* **Reachability and variant mining** read public advisories and fix commits from OSV.dev and
  GitHub, cached locally. They send no target code anywhere.
* **AI triage is opt-in and sends code to a third party.** `vulnflow ai-triage` is the only
  command that sends source code off the machine (to Anthropic's API). It is never run by
  `hunt` or any other command. It shows exactly what would be sent and asks first. Use it only
  where sending that code is allowed: public open-source code is usually fine. Do not use it on
  private code, embargoed fixes or unpublished vulnerability details without the owner's
  agreement. Secret findings and secret-bearing files are never sent, and credentials in
  snippets are redacted, but redaction is best effort: run `--dry-run --show-payload` if in
  doubt. The model's verdict is a second opinion. You still verify every finding yourself.
  Every use is written to the audit log.

## Detector modules, the console and sweeps (v0.5, v0.6)

* **Modules read, they do not attack.** A module gets the text and syntax tree of one source file
  and reports lines. It contains no payload, sends nothing and never runs the analysed code.
  Contributions that add exploits, payload generators or network probes will not be accepted.
* **Your own modules run with your rights.** VulnFlow loads them from `~/.config/vulnflow/modules`
  only, never from an analysed project. Review a module before you copy it there.
* **The console is not a shortcut.** Every command in it, including resource scripts, goes through
  the same scope check, confirmations and audit log as the command line.
* **A sweep is not a mass report.** `vulnflow sweep` searches the source of projects you listed in
  `scope.yml`, locally. Verify each finding by hand and report each root cause once, privately. Never
  open issues in bulk: unverified reports cost volunteers time and discredit real ones.
* **A finding is a lead.** Most are false positives or unreachable. Read the code, build the canary
  PoC, verify it in the sandbox and run the known-CVE check before you contact a maintainer. Do not
  send tool output to projects as a vulnerability report.
* **The ranking is learned from published CVEs only** (the tuning cases in `bench/`). Nothing is
  learned from your targets or your triage decisions.

## Experiments (v0.7)

* **Experiments run the target's own functions, only in the sandbox.** `vulnflow prove` and `hunt --prove`
  load single functions of a checked-out project inside the same container as PoCs and fuzzing: no network,
  read-only image and source tree, non-root, no capabilities, memory, CPU, process and time limits. Nothing
  is sent to a running service.
* **Every input is a canary.** A marker file next to the base directory, a marker string, a pickle or YAML
  document whose only effect is to create an empty directory in the container's `/tmp`, an `alert(1)` that no
  browser ever renders, or a long run of one character. Shells, processes, databases and sockets are replaced
  by recorders: an "injected command" is a string that was *recorded*, never executed.
* **A succeeded experiment is evidence about one function, not a vulnerability.** *Bypass* means the function
  refused a plainly bad input and accepted a variant of it; *reached* means that, with everything else mocked,
  the input arrived at a sink unchanged. Whether an attacker can call that function with that input, and
  whether the project treats it as a security boundary, you decide by reading the code. Then write a PoC
  against the installed package, verify it, and run the known-CVE check before you report anything.
