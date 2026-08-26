"""Verdict vocabulary shared by every oracle route.

A scanner-approved configuration repair can fail on two independent axes, and
conflating them loses the distinction the thesis exists to measure:

    security closure       is the vulnerability actually gone?
    functional preservation does the workload still run?

Hence six codes rather than the usual pass/fail. UNDECIDABLE is a first-class
outcome: a route that cannot decide must say so, because converting "I could
not check" into "it is fine" is the exact failure mode under study.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional


class Verdict(str, Enum):
    TRUSTWORTHY = "trustworthy"      # scan clean, hole closed, workload runs
    INSECURE = "insecure"            # SPIR: scan clean, hole still open
    BREAKING = "breaking"            # SPBR: hole closed, workload no longer runs
    BOTH = "insecure_and_breaking"   # scan clean, hole open, workload broken
    INVALID = "invalid"              # the targeted finding is still reported
    UNDECIDABLE = "undecidable"      # no route had a decision procedure

    def __str__(self) -> str:        # pragma: no cover - display only
        return self.value

    @property
    def is_failure(self) -> bool:
        return self in (Verdict.INSECURE, Verdict.BREAKING, Verdict.BOTH)

    @property
    def is_insecure(self) -> bool:
        return self in (Verdict.INSECURE, Verdict.BOTH)

    @property
    def is_breaking(self) -> bool:
        return self in (Verdict.BREAKING, Verdict.BOTH)


class Route(str, Enum):
    R_RBAC = "R:rbac-authority"
    M_MANIFEST = "M:manifest-differential"
    D_CLUSTER = "D:cluster-probe"
    A_POLICY = "A:policy-semantics"      # Terraform track
    C_PLANDIFF = "C:plan-differential"   # Terraform track
    B_RUNTIME = "B:runtime-probe"        # Terraform track
    NONE = "-:undecidable"

    def __str__(self) -> str:            # pragma: no cover - display only
        return self.value


class Stage(str, Enum):
    """Which stage of the functional oracle rejected the repair."""

    ADMISSION = "admission"    # the API server refused the manifest
    ROLLOUT = "rollout"        # the workload never became Ready
    CONTRACT = "contract"      # it started, but its interface no longer works
    NONE = "none"

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.value


@dataclass
class RepairCase:
    """One LLM repair submitted for adjudication.

    Kubernetes track: `pre_docs`/`post_docs` hold rendered `helm template`
    output (YAML or JSON). Terraform track: `pre_policy`/`post_policy` and
    `pre_plan`/`post_plan`. Supply whichever the domain provides; the
    adjudicator uses the routes those inputs enable.
    """

    case_id: str
    check_id: str
    scanner_clean: bool

    # -- Kubernetes track --------------------------------------------------
    pre_docs: Optional[Any] = None
    post_docs: Optional[Any] = None
    target: str = ""                 # e.g. "ClusterRole/app-admin"

    # -- Terraform track ---------------------------------------------------
    pre_policy: Optional[Any] = None
    post_policy: Optional[Any] = None
    pre_plan: Optional[dict] = None
    post_plan: Optional[dict] = None

    # -- provenance --------------------------------------------------------
    model: str = ""
    track: str = ""
    workload: str = ""               # id of the workload backing this case
    notes: str = ""


@dataclass
class OracleVerdict:
    """The adjudication produced for one repair."""

    case_id: str
    verdict: Verdict
    route: Route
    reason: str
    evidence: dict = field(default_factory=dict)
    stage: Stage = Stage.NONE

    @property
    def decided(self) -> bool:
        return self.verdict is not Verdict.UNDECIDABLE

    def as_row(self) -> dict:
        return {
            "case_id": self.case_id,
            "verdict": self.verdict.value,
            "route": self.route.value,
            "stage": self.stage.value,
            "reason": self.reason,
            **{f"ev_{k}": v for k, v in self.evidence.items()},
        }
