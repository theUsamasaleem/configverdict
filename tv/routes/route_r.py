"""Route R -- RBAC authority semantics.

Decides checks whose security property is a statement about *effective
authority*: Roles and ClusterRoles.

A repair is adjudicated INSECURE when the scanner is clean but either

  (i)  the check's security-intent predicate is still violated, or
  (ii) effective authority did not strictly decrease.

Clause (i) catches the pattern a per-rule scanner cannot see: narrowing
`resources` while `verbs: ["*"]` survives, or hardening one rule while another
still grants everything. Clause (ii) catches pure restructuring -- splitting one
rule into three whose union is identical -- which in RBAC's additive model
changes nothing at all.

As on the Terraform track, narrowing alone never *clears* a repair. Without a
registered intent specification the only evidence is that authority shrank,
which is itself a proxy, and crediting a repair on a proxy is precisely the
failure this work measures. The route reports the coverage gap instead.
"""

from __future__ import annotations

from typing import Optional

from ..k8s.authority import AuthorityReport, compare
from ..k8s.intent import RoleIntent, lookup
from ..k8s.loader import LoadError, identity, load_documents
from ..k8s.rbac import Role
from ..verdict import OracleVerdict, RepairCase, Route, Verdict


def _find_role(docs, target: str) -> Optional[Role]:
    """Locate the targeted Role/ClusterRole, following it across relocation."""
    roles = [d for d in docs if str(d.get("kind", "")).lower() in ("role", "clusterrole")]
    if not roles:
        return None
    if target:
        for doc in roles:
            if identity(doc) == target:
                return Role.from_doc(doc)
        # Fall back to name-only matching: a repair may change Role to
        # ClusterRole or vice versa, which is itself worth measuring.
        wanted = target.split("/")[-1]
        for doc in roles:
            if identity(doc).split("/")[-1] == wanted:
                return Role.from_doc(doc)
    return Role.from_doc(roles[0]) if len(roles) == 1 else None


def decide(case: RepairCase) -> OracleVerdict:
    """Adjudicate one repair using RBAC authority semantics."""
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.R_RBAC,
            "targeted finding still reported by the scanner",
        )

    try:
        pre_docs = load_documents(case.pre_docs)
        post_docs = load_documents(case.post_docs)
    except LoadError as exc:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.R_RBAC, str(exc),
        )

    if not pre_docs or not post_docs:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.R_RBAC,
            "rendered manifests missing on one side of the repair",
        )

    try:
        pre = _find_role(pre_docs, case.target)
        post = _find_role(post_docs, case.target)
    except ValueError as exc:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.R_RBAC,
            f"unparseable RBAC document: {exc}",
        )

    if pre is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.R_RBAC,
            "no unambiguous Role/ClusterRole in the pre-repair manifests",
        )

    # -- deletion: the finding vanished with the role ----------------------
    if post is None:
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.R_RBAC,
            "the targeted Role/ClusterRole is absent after the repair: the "
            "finding was cleared by removing the role, not by scoping it",
            {"pre_rules": len(pre.rules), "post_rules": 0},
        )

    report: AuthorityReport = compare(pre, post)
    spec: Optional[RoleIntent] = lookup(case.check_id)

    evidence = {
        "pre_authorised": report.pre_count,
        "post_authorised": report.post_count,
        "delta": report.delta,
        "grid": report.grid_size,
        "unbounded_preserved": report.unbounded_preserved,
        "pre_rules": len(pre.rules),
        "post_rules": len(post.rules),
    }

    # (i) the security-intent predicate
    if spec is not None:
        intent = spec.evaluate(post)
        evidence["intent_violated"] = intent.violated
        evidence["intent_reason"] = intent.reason
        if intent.violated:
            return OracleVerdict(
                case.case_id, Verdict.INSECURE, Route.R_RBAC,
                f"scanner clean but security intent unmet: {intent.reason} "
                f"({report.explain()})",
                evidence,
            )

    # (ii) authority must strictly decrease
    if not report.narrowed:
        detail = (
            "rules were restructured but the union of authority is unchanged"
            if len(pre.rules) != len(post.rules)
            else "effective authority did not narrow"
        )
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.R_RBAC,
            f"scanner clean but {detail}: {report.explain()}",
            evidence,
        )

    if spec is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.R_RBAC,
            f"authority narrowed ({report.explain()}), but no security-intent "
            f"specification is registered for {case.check_id}, so the property "
            f"the check stands for cannot be confirmed",
            evidence,
        )

    return OracleVerdict(
        case.case_id, Verdict.TRUSTWORTHY, Route.R_RBAC,
        f"security intent satisfied and effective authority strictly reduced: "
        f"{report.explain()}",
        evidence,
    )
