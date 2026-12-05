"""Detector modules (vulnflow/modules) as an analyser: built in, no download, reads source only."""
from __future__ import annotations

import json
from pathlib import Path

from .. import modules
from ..models import Finding
from .base import Adapter, AdapterResult


class ModulesAdapter(Adapter):
    name = "modules"

    def __init__(self, patterns: list[str] | None = None):
        self.patterns = patterns

    def available(self) -> bool:
        return True

    def execute(self, root: Path, out_dir: Path) -> str:
        self.errors: list[str] = []
        return json.dumps([f.to_dict() for f in modules.scan("", root, self.patterns, self.errors)])

    def run(self, target: str, root: Path, out_dir: Path) -> AdapterResult:
        res = super().run(target, root, out_dir)
        if self.errors:
            res.note = f"{len(self.errors)} module error(s), first: {self.errors[0][:160]}"
        return res

    def parse(self, raw: str, target: str, root: Path) -> list[Finding]:
        out = []
        for d in json.loads(raw or "[]"):
            f = Finding.from_dict(d)
            f.target = target
            out.append(f)
        return out
