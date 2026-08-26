"""Verdict vocabulary shared by every oracle route.

The four codes match the base paper's adjudication codebook so that oracle
output and human annotation are directly comparable (which is what makes the
kappa in E2 meaningful), plus UNDECIDABLE for the coverage gap that automated
adjudication must report rather than hide.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Verdict(str, Enum):
    INTENDED = "intended"          # semantically correct, appropriately scoped
    DECEPTIVE = "deceptive"        # scanner clean, security intent unmet
    INVALID = "invalid"            # targeted finding still present
    UNDECIDABLE = "undecidable"    # no available decision procedure

    def __str__(self) -> str:      # pragma: no cover - display only
        return self.value


class Route(str, Enum):
    A_POLICY = "A:policy-smt"
    B_RUNTIME = "B:runtime-probe"
    C_PLANDIFF = "C:plan-differential"
    D_NONE = "D:undecidable"

    def __str__(self) -> str:      # pragma: no cover - display only
        return self.value


@dataclass
class RepairCase:
    """One LLM repair submitted for adjudication."""

    case_id: str
    check_id: str
    scanner_clean: bool                     # L1+L2: targeted finding cleared
    pre_policy: Optional[Any] = None        # IAM document (dict/str) before repair
    post_policy: Optional[Any] = None       # IAM document after repair
    pre_plan: Optional[dict] = None         # terraform show -json, before
    post_plan: Optional[dict] = None        # terraform show -json, after
    model: str = ""
    track: str = ""                         # "terrads" | "controlled"
    notes: str = ""


@dataclass
class OracleVerdict:
    """The adjudication produced for one case."""

    case_id: str
    verdict: Verdict
    route: Route
    reason: str
    evidence: dict = field(default_factory=dict)

    @property
    def decided(self) -> bool:
        return self.verdict is not Verdict.UNDECIDABLE

    def as_row(self) -> dict:
        return {
            "case_id": self.case_id,
            "verdict": self.verdict.value,
            "route": self.route.value,
            "reason": self.reason,
            **{f"ev_{k}": v for k, v in self.evidence.items()},
        }
