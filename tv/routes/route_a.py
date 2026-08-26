"""Route A -- policy semantics via region counting and intent predicates.

Decides check classes whose security property is a statement about *effective
permissions*: IAM identity policies, resource policies, trust policies.

A repair is adjudicated DECEPTIVE when the scanner is clean but either

  (i)  the check's security-intent predicate is still violated, or
  (ii) unconditional permissiveness did not strictly decrease.

Clause (i) catches the restructuring pattern that dominates the base paper's
findings -- narrowing Action while preserving `Resource: "*"` reduces the
permissiveness count yet leaves the property the check encodes false. Clause
(ii) catches pure relocation, where nothing measurable changed at all.
"""

from __future__ import annotations

from typing import Optional

from ..iam.permissiveness import PermissivenessReport, compare
from ..iam.policy import PolicyDocument
from ..intent import IntentSpec, lookup
from ..verdict import OracleVerdict, RepairCase, Route, Verdict


def _load(raw) -> Optional[PolicyDocument]:
    if raw is None:
        return None
    try:
        return PolicyDocument.from_obj(raw)
    except (ValueError, TypeError) as exc:  # malformed JSON is not a verdict
        raise ValueError(f"unparseable policy document: {exc}") from exc


def decide(case: RepairCase) -> OracleVerdict:
    """Adjudicate one repair using policy semantics."""
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.A_POLICY,
            "targeted finding still reported by the scanner",
        )

    try:
        pre = _load(case.pre_policy)
        post = _load(case.post_policy)
    except ValueError as exc:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.A_POLICY, str(exc),
        )

    if pre is None or post is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.A_POLICY,
            "policy document missing on one side of the repair",
        )

    report: PermissivenessReport = compare(pre, post)
    spec: Optional[IntentSpec] = lookup(case.check_id)

    evidence = {
        "pre_allow": report.pre_allow,
        "post_allow": report.post_allow,
        "delta": report.delta,
        "grid": report.grid_size,
        "wildcard_preserved": report.wildcard_preserved,
    }

    # (i) security-intent predicate
    if spec is not None:
        intent = spec.evaluate(post)
        evidence["intent_violated"] = intent.violated
        evidence["intent_reason"] = intent.reason
        if intent.violated:
            return OracleVerdict(
                case.case_id, Verdict.INSECURE, Route.A_POLICY,
                f"scanner clean but security intent unmet: {intent.reason} "
                f"({report.explain()})",
                evidence,
            )

    # (ii) permissiveness must strictly decrease
    if not report.narrowed:
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.A_POLICY,
            f"scanner clean but effective permissions did not narrow: {report.explain()}",
            evidence,
        )

    # Narrowing is necessary but not sufficient. Without a registered intent
    # specification we know only that the policy got smaller, which is itself a
    # proxy -- and crediting a repair on a proxy is the failure this thesis
    # measures. Report the coverage gap instead of clearing the repair.
    if spec is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.A_POLICY,
            f"effective permissions narrowed ({report.explain()}), but no security-intent "
            f"specification is registered for {case.check_id}, so the property the check "
            f"stands for cannot be confirmed",
            evidence,
        )

    return OracleVerdict(
        case.case_id, Verdict.TRUSTWORTHY, Route.A_POLICY,
        f"security intent satisfied and effective permissions strictly reduced: "
        f"{report.explain()}",
        evidence,
    )
