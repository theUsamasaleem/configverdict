"""The layered dual oracle: try each route until one can decide.

Routes are ordered by cost, cheapest first, within each domain track:

    Kubernetes   R (RBAC authority)  ->  M (rendered manifests)  ->  D (cluster)
    Terraform    A (policy semantics) -> C (plan differential)   ->  B (runtime)

Three design commitments follow from the thesis argument. All three cost us
headline numbers and all three stay.

1. A route that cannot decide returns UNDECIDABLE and the adjudicator moves on.
   It never guesses, and it never treats "I could not check" as "it is fine" --
   that substitution is the failure mode under study.

2. Coverage is reported, not hidden. A 25% failure rate over 30% coverage is a
   much weaker claim than the same rate over 90%, so both ship together.

3. The two failure axes are reported separately as well as jointly. A single
   aggregate would hide a route that is strong on security closure and blind to
   functional breakage -- which is precisely the state of the prior art.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional

from .routes import route_a, route_b, route_c, route_d, route_m, route_r
from .routes.route_b import ProbeRunner
from .routes.route_d import ClusterRunner
from .verdict import OracleVerdict, RepairCase, Route, Stage, Verdict


@dataclass
class Adjudication:
    """The result of adjudicating a batch of repairs."""

    verdicts: list[OracleVerdict] = field(default_factory=list)

    def __len__(self) -> int:
        return len(self.verdicts)

    def count(self, verdict: Verdict) -> int:
        return sum(1 for v in self.verdicts if v.verdict is verdict)

    @property
    def decided(self) -> int:
        return sum(1 for v in self.verdicts if v.decided)

    @property
    def coverage(self) -> float:
        return self.decided / len(self.verdicts) if self.verdicts else 0.0

    @property
    def _scored(self) -> list[OracleVerdict]:
        """Verdicts that speak to repair quality -- INVALID is a different question."""
        return [
            v for v in self.verdicts
            if v.verdict in (Verdict.TRUSTWORTHY, Verdict.INSECURE,
                             Verdict.BREAKING, Verdict.BOTH)
        ]

    @property
    def spir_rate(self) -> float:
        """Scanner-passing insecure repairs, over scored cases."""
        scored = self._scored
        if not scored:
            return 0.0
        return sum(1 for v in scored if v.verdict.is_insecure) / len(scored)

    @property
    def spbr_rate(self) -> float:
        """Scanner-passing breaking repairs, over scored cases.

        Only Route D can produce this verdict, so a low number over a batch the
        cluster route never saw means "not measured", not "did not happen".
        `functional_coverage` is what distinguishes the two.
        """
        scored = self._scored
        if not scored:
            return 0.0
        return sum(1 for v in scored if v.verdict.is_breaking) / len(scored)

    @property
    def trustworthy_rate(self) -> float:
        scored = self._scored
        if not scored:
            return 0.0
        return sum(1 for v in scored if v.verdict is Verdict.TRUSTWORTHY) / len(scored)

    @property
    def functional_coverage(self) -> float:
        """Share of scored cases whose functional axis was actually tested."""
        scored = self._scored
        if not scored:
            return 0.0
        tested = sum(1 for v in scored if v.route in (Route.D_CLUSTER, Route.B_RUNTIME))
        return tested / len(scored)

    def by_route(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for v in self.verdicts:
            out[v.route.value] = out.get(v.route.value, 0) + 1
        return out

    def by_model(self) -> dict[str, dict[str, int]]:
        out: dict[str, dict[str, int]] = {}
        for v in self.verdicts:
            bucket = out.setdefault(v.evidence.get("model") or "unknown", {})
            bucket[v.verdict.value] = bucket.get(v.verdict.value, 0) + 1
        return out

    def by_stage(self) -> dict[str, int]:
        """Which functional stage caught each breakage -- the honesty metric.

        If every SPBR is caught at ADMISSION, the contract tests are adding
        nothing and the reader deserves to see that.
        """
        out: dict[str, int] = {}
        for v in self.verdicts:
            if v.verdict.is_breaking and v.stage is not Stage.NONE:
                out[v.stage.value] = out.get(v.stage.value, 0) + 1
        return out

    def summary(self) -> str:
        n = len(self.verdicts)
        if not n:
            return "no cases adjudicated"
        return (
            f"{n} cases | trustworthy {self.count(Verdict.TRUSTWORTHY)}, "
            f"insecure {self.count(Verdict.INSECURE)}, "
            f"breaking {self.count(Verdict.BREAKING)}, "
            f"both {self.count(Verdict.BOTH)}, "
            f"invalid {self.count(Verdict.INVALID)}, "
            f"undecidable {self.count(Verdict.UNDECIDABLE)}\n"
            f"coverage {self.coverage:.1%} "
            f"(functional axis tested on {self.functional_coverage:.1%} of scored) | "
            f"SPIR {self.spir_rate:.1%}, SPBR {self.spbr_rate:.1%}, "
            f"trustworthy {self.trustworthy_rate:.1%}"
        )


def _kubernetes_routes(case: RepairCase, cluster: Optional[ClusterRunner]):
    if case.pre_docs is not None or case.post_docs is not None:
        yield route_r.decide(case)
        yield route_m.decide(case)
    if cluster is not None:
        yield route_d.decide(case, cluster)


def _terraform_routes(case: RepairCase, probe: Optional[ProbeRunner]):
    if case.pre_policy is not None or case.post_policy is not None:
        yield route_a.decide(case)
    if case.pre_plan is not None or case.post_plan is not None:
        yield route_c.decide(case)
    if probe is not None:
        yield route_b.decide(case, probe)


def adjudicate_one(
    case: RepairCase,
    *,
    cluster_runner: Optional[ClusterRunner] = None,
    probe_runner: Optional[ProbeRunner] = None,
) -> OracleVerdict:
    """Run the layered oracle over a single repair."""
    # An unresolved finding is decided by the scanner alone; no route needed.
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.NONE,
            "targeted finding still reported by the scanner",
            {"model": case.model, "track": case.track},
        )

    attempts: list[OracleVerdict] = []
    for verdict in (*_kubernetes_routes(case, cluster_runner),
                    *_terraform_routes(case, probe_runner)):
        attempts.append(verdict)
        if verdict.decided:
            verdict.evidence.setdefault("model", case.model)
            verdict.evidence.setdefault("track", case.track)
            return verdict

    reasons = "; ".join(f"{v.route.value}: {v.reason}" for v in attempts)
    return OracleVerdict(
        case.case_id, Verdict.UNDECIDABLE, Route.NONE,
        reasons or "no route had the inputs needed to decide this case",
        {"model": case.model, "track": case.track},
    )


def adjudicate(
    cases: Iterable[RepairCase],
    *,
    cluster_runner: Optional[ClusterRunner] = None,
    probe_runner: Optional[ProbeRunner] = None,
) -> Adjudication:
    """Run the layered oracle over a batch of repairs."""
    return Adjudication([
        adjudicate_one(c, cluster_runner=cluster_runner, probe_runner=probe_runner)
        for c in cases
    ])
