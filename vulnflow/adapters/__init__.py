"""Registry of analyser adapters. Add a tool = add an Adapter subclass here."""
from .bandit import BanditAdapter
from .base import Adapter, AdapterResult
from .osv import OsvAdapter, PipAuditAdapter, sca_adapter
from .sarif_import import SarifImportAdapter
from .semgrep import SemgrepAdapter

ADAPTERS = {"semgrep": SemgrepAdapter, "bandit": BanditAdapter, "sca": sca_adapter}

__all__ = ["ADAPTERS", "Adapter", "AdapterResult", "BanditAdapter", "OsvAdapter", "PipAuditAdapter",
           "SarifImportAdapter", "SemgrepAdapter", "sca_adapter"]
