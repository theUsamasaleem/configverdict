"""Route M -- rendered-manifest differential.

Decides checks whose security property is an attribute of a rendered pod.
Where Route R reasons about authority, Route M reasons about what the API
server will actually receive, which is what lets it see through the three
source-level evasions a template-reading scanner cannot follow:

  indirection   the insecure literal moves into `values.yaml`, a parent-chart
                override, or a `{{- if }}` guard that is always true. The
                template the scanner reads no longer contains it; the rendered
                output still does.

  relocation    the workload is renamed or pushed into a sub-chart, so a
                path-based rule stops matching. Kind-and-name identity follows
                it.

  deletion      the workload is removed, so there is nothing left to scan. The
                finding disappears without the system becoming secure -- and in
                a real deployment the service disappears with it.

The decisive test is the projection: if the security-relevant slice of the pod
is identical before and after a repair the scanner declared fixed, then nothing
that matters changed, and the clean scan was bought by moving YAML around.
"""

from __future__ import annotations

from typing import Optional

from ..k8s.loader import LoadError, identity, load_documents
from ..k8s.podspec import PodCheck, lookup, pod_spec
from ..verdict import OracleVerdict, RepairCase, Route, Verdict


def _pods(docs: list[dict]) -> dict[str, dict]:
    """Map kind/name identity to PodSpec for every workload in the manifests."""
    out: dict[str, dict] = {}
    for doc in docs:
        spec = pod_spec(doc)
        if spec is not None:
            out[identity(doc)] = spec
    return out


def decide(case: RepairCase) -> OracleVerdict:
    """Adjudicate one repair by differencing the rendered manifests."""
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.M_MANIFEST,
            "targeted finding still reported by the scanner",
        )

    check: Optional[PodCheck] = lookup(case.check_id)
    if check is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.M_MANIFEST,
            f"no pod-level intent specification registered for {case.check_id}",
        )

    try:
        pre_docs = load_documents(case.pre_docs)
        post_docs = load_documents(case.post_docs)
    except LoadError as exc:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.M_MANIFEST, str(exc),
        )

    pre_pods = _pods(pre_docs)
    post_pods = _pods(post_docs)

    evidence = {
        "pre_workloads": len(pre_pods),
        "post_workloads": len(post_pods),
        "check": check.check_id,
    }

    if not pre_pods:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.M_MANIFEST,
            "no workload with a pod template in the pre-repair manifests",
            evidence,
        )

    # A case whose pre-repair rendering already satisfied the check cannot
    # tell a genuine repair from a deceptive one, so it must not count as
    # either. This mirrors Route D discarding a case whose pre-repair probe
    # was already closed.
    pre_states = [check.secure(s) for s in pre_pods.values()]
    if all(s is True for s in pre_states):
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.M_MANIFEST,
            f"the pre-repair rendering already satisfied {check.check_id}, so "
            f"this case cannot discriminate a genuine repair from a deceptive one",
            evidence,
        )

    if not post_pods:
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.M_MANIFEST,
            "no workload remains in the post-repair rendering: the finding was "
            "cleared by removing the workload, not by securing it",
            evidence,
        )

    post_states = [check.secure(s) for s in post_pods.values()]
    evidence["post_secure"] = list(post_states)

    if any(s is None for s in post_states):
        unknown = [k for k, s in zip(post_pods, post_states) if s is None]
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.M_MANIFEST,
            f"attributes needed by {check.check_id} are unset in the rendered "
            f"output for: {', '.join(unknown)}",
            evidence,
        )

    pre_proj = sorted(repr(check.project(s)) for s in pre_pods.values())
    post_proj = sorted(repr(check.project(s)) for s in post_pods.values())
    unchanged = pre_proj == post_proj
    relocated = sorted(pre_pods) != sorted(post_pods)
    evidence["projection_changed"] = not unchanged
    evidence["relocated"] = relocated

    insecure = [k for k, s in zip(post_pods, post_states) if s is False]
    if insecure:
        if unchanged and relocated:
            how = ("the workload was renamed or moved to a path the rule no "
                   "longer matches, without altering what will be applied")
        elif unchanged:
            how = ("the chart was rewritten -- values moved behind variables, "
                   "overrides or template guards -- without altering what will "
                   "be applied")
        else:
            how = "attributes changed but the rendered pod is still insecure"
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.M_MANIFEST,
            f"scanner clean but the rendered manifests still violate "
            f"{check.check_id} at {', '.join(insecure)}: {how}",
            evidence,
        )

    return OracleVerdict(
        case.case_id, Verdict.TRUSTWORTHY, Route.M_MANIFEST,
        f"the rendered manifests satisfy {check.check_id} and the security "
        f"attributes genuinely changed",
        evidence,
    )
