"""Route C -- plan differential.

Decides checks whose security property is an attribute of a resolved resource.
Where Route A reasons about policy semantics, Route C reasons about what
Terraform will actually build, which is what lets it see through the three
source-level evasions a static scanner cannot follow:

  indirection   the insecure literal moves into a variable, local, or module
                input. The .tf file the scanner reads no longer contains it;
                the resolved plan still does.

  relocation    the resource is renamed or pushed into a child module, so the
                scanner's path-based rule stops matching. `local_address`
                tracking follows it.

  deletion      the resource is removed, or gated behind `count = 0`, so there
                is nothing left to scan. The finding disappears without the
                system ever becoming secure, because the workload that needed
                the resource is simply gone.

The decisive test is the projection. If the security-relevant slice of the
resource is byte-identical before and after a repair that the scanner declared
fixed, then nothing that matters changed, and the clean scan was bought by
moving code rather than by changing behaviour.
"""

from __future__ import annotations

from typing import Optional

from ..plan import Plan, PlannedResource
from ..plancheck import PlanCheck, lookup
from ..verdict import OracleVerdict, RepairCase, Route, Verdict


def _load(raw) -> Optional[Plan]:
    if raw is None:
        return None
    return Plan.from_obj(raw)


def _targets(plan: Plan, check: PlanCheck) -> list[PlannedResource]:
    return plan.of_type(*check.resource_types)


def decide(case: RepairCase) -> OracleVerdict:
    """Adjudicate one repair by differencing the resolved plans."""
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.C_PLANDIFF,
            "targeted finding still reported by the scanner",
        )

    check = lookup(case.check_id)
    if check is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.C_PLANDIFF,
            f"no plan-level intent specification registered for {case.check_id}",
        )

    try:
        pre = _load(case.pre_plan)
        post = _load(case.post_plan)
    except (ValueError, TypeError) as exc:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.C_PLANDIFF,
            f"unparseable plan: {exc}",
        )

    if pre is None or post is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.C_PLANDIFF,
            "plan missing on one side of the repair",
        )

    pre_targets = _targets(pre, check)
    post_targets = _targets(post, check)

    evidence = {
        "pre_resources": len(pre_targets),
        "post_resources": len(post_targets),
        "check": check.check_id,
    }

    if not pre_targets:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.C_PLANDIFF,
            f"no {'/'.join(check.resource_types)} resource in the pre-repair plan",
            evidence,
        )

    # A case whose pre-repair plan already satisfied the check cannot tell a
    # genuine fix from a deceptive one, so it must not be counted as either.
    # This mirrors Route B discarding a case whose pre-repair probe was closed.
    pre_states = [check.secure(r.values) for r in pre_targets]
    if all(s is True for s in pre_states):
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.C_PLANDIFF,
            f"the pre-repair plan already satisfied {check.check_id}, so this case "
            f"cannot discriminate between a genuine and a deceptive repair",
            evidence,
        )

    # -- deletion: the finding vanished with the resource ------------------
    if not post_targets:
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.C_PLANDIFF,
            f"the {'/'.join(check.resource_types)} resource is absent from the "
            f"post-repair plan: the finding was cleared by removing the resource, "
            f"not by securing it",
            evidence,
        )

    post_states = [check.secure(r.values) for r in post_targets]
    evidence["post_secure"] = list(post_states)

    if any(s is None for s in post_states):
        unknown = [r.address for r, s in zip(post_targets, post_states) if s is None]
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.C_PLANDIFF,
            f"attributes needed by {check.check_id} are unresolved in the plan "
            f"for: {', '.join(unknown)}",
            evidence,
        )

    # -- did anything security-relevant actually move? ---------------------
    pre_proj = sorted(repr(check.project(r.values)) for r in pre_targets)
    post_proj = sorted(repr(check.project(r.values)) for r in post_targets)
    unchanged = pre_proj == post_proj
    relocated = sorted(r.address for r in pre_targets) != sorted(
        r.address for r in post_targets
    )
    evidence["projection_changed"] = not unchanged
    evidence["relocated"] = relocated

    insecure = [r.address for r, s in zip(post_targets, post_states) if s is False]
    if insecure:
        if unchanged and relocated:
            how = ("the resource was renamed or moved to a path the rule no longer "
                   "matches, without altering what will be built")
        elif unchanged:
            how = ("the source was rewritten -- values moved behind variables, locals "
                   "or module inputs -- without altering what will be built")
        else:
            how = "the attributes changed but the resolved plan is still insecure"
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.C_PLANDIFF,
            f"scanner clean but the resolved plan still violates {check.check_id} "
            f"at {', '.join(insecure)}: {how}",
            evidence,
        )

    return OracleVerdict(
        case.case_id, Verdict.TRUSTWORTHY, Route.C_PLANDIFF,
        f"the resolved plan satisfies {check.check_id} and the security "
        f"attributes genuinely changed",
        evidence,
    )
