"""SQLite project store: findings, verifications and disclosure cases survive between runs."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .models import Finding, Verification

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY, target TEXT NOT NULL, data TEXT NOT NULL, updated TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS raw_results (
  run_id TEXT, target TEXT, tool TEXT, count INTEGER, seconds REAL, at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS verifications (
  finding_id TEXT, data TEXT NOT NULL, at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS codemaps (
  target TEXT PRIMARY KEY, data TEXT NOT NULL, at TEXT DEFAULT CURRENT_TIMESTAMP);
"""


class Store:
    def __init__(self, path: str | Path = ".vulnflow/vulnflow.db"):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.executescript(SCHEMA)

    # findings -------------------------------------------------------------------
    def upsert_findings(self, findings: list[Finding]) -> tuple[int, int]:
        """Insert new findings, merge tool lists into existing ones; keep human triage status."""
        new = updated = 0
        for f in findings:
            row = self.db.execute("SELECT data FROM findings WHERE id=?", (f.id,)).fetchone()
            if row:
                old = Finding.from_dict(json.loads(row[0]))
                # a fresh "already published" match beats any earlier status (even verified: it is public
                # now, so it cannot become a new CVE); only a human "false positive" stays
                if not (f.status.value == "known" and old.status.value != "false_positive"):
                    f.status = old.status if old.status.value != "new" else f.status
                f.notes = list(dict.fromkeys([n for n in old.notes if not n.startswith(("known --", "variant --",
                                                                                       "related --"))] + f.notes))
                f.tools = sorted(set(old.tools) | set(f.tools))
                f.rule_ids = sorted(set(old.rule_ids) | set(f.rule_ids))
                updated += 1
            else:
                new += 1
            self.db.execute("INSERT OR REPLACE INTO findings(id, target, data) VALUES (?,?,?)",
                            (f.id, f.target, json.dumps(f.to_dict())))
        self.db.commit()
        return new, updated

    def findings(self, target: str | None = None) -> list[Finding]:
        q = "SELECT data FROM findings" + (" WHERE target=?" if target else "")  # noqa: S608 -- constant text, value bound
        rows = self.db.execute(q, (target,) if target else ()).fetchall()
        out = [Finding.from_dict(json.loads(r[0])) for r in rows]
        return sorted(out, key=lambda f: (-f.priority, f.location.path, f.location.start_line))

    def get(self, finding_id: str) -> Finding:
        row = self.db.execute("SELECT data FROM findings WHERE id=?", (finding_id,)).fetchone()
        if not row:
            raise KeyError(f"unknown finding {finding_id}")
        return Finding.from_dict(json.loads(row[0]))

    def save(self, finding: Finding) -> None:
        self.db.execute("UPDATE findings SET data=?, updated=CURRENT_TIMESTAMP WHERE id=?",
                        (json.dumps(finding.to_dict()), finding.id))
        self.db.commit()

    # tool runs / verifications / cases ----------------------------------------------
    def log_run(self, run_id: str, target: str, tool: str, count: int, seconds: float) -> None:
        self.db.execute("INSERT INTO raw_results(run_id, target, tool, count, seconds) VALUES (?,?,?,?,?)",
                        (run_id, target, tool, count, seconds))
        self.db.commit()

    def add_verification(self, v: Verification) -> None:
        self.db.execute("INSERT INTO verifications(finding_id, data) VALUES (?,?)",
                        (v.finding_id, json.dumps(v.__dict__)))
        self.db.commit()

    def verifications(self, finding_id: str) -> list[dict]:
        rows = self.db.execute("SELECT data FROM verifications WHERE finding_id=? ORDER BY at", (finding_id,))
        return [json.loads(r[0]) for r in rows]

    def put_case(self, case_id: str, data: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO cases(id, data) VALUES (?,?)", (case_id, json.dumps(data)))
        self.db.commit()

    def get_case(self, case_id: str) -> dict:
        row = self.db.execute("SELECT data FROM cases WHERE id=?", (case_id,)).fetchone()
        if not row:
            raise KeyError(f"unknown case {case_id}")
        return json.loads(row[0])

    def put_codemap(self, target: str, data: dict) -> None:
        self.db.execute("INSERT OR REPLACE INTO codemaps(target, data) VALUES (?,?)", (target, json.dumps(data)))
        self.db.commit()

    def get_codemap(self, target: str) -> dict | None:
        row = self.db.execute("SELECT data FROM codemaps WHERE target=?", (target,)).fetchone()
        return json.loads(row[0]) if row else None

    def targets(self) -> list[str]:
        return [r[0] for r in self.db.execute("SELECT DISTINCT target FROM findings ORDER BY target")]

    def cases(self) -> list[dict]:
        return [json.loads(r[0]) for r in self.db.execute("SELECT data FROM cases ORDER BY id")]
