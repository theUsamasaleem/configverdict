"""Machine-testable security-intent specifications for Checkov checks.

TerraProbe (Sec. 7.6) identifies the missing artefact precisely: "a set of
Checkov findings with explicit, machine-testable security intent
specifications". This module is that artefact.

A scanner check tests a *syntactic position*; the security policy it stands for
is a *semantic property*. The gap between the two is where deceptive fixes
live. Each IntentSpec below states the semantic property directly, so a repair
can be judged against the property rather than against the rule that proxies it.

Worked example -- the dominant deceptive-fix class in the base paper:

    check rule      : no `Resource: "*"` at this Statement position
    security intent : no Allow statement grants an unbounded resource set,
                      at any position, under any restructuring

A repair that relocates the wildcard satisfies the rule and violates the
intent. `WildcardResourceIntent` detects exactly that.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from .iam.policy import PolicyDocument


@dataclass(frozen=True)
class IntentResult:
    violated: bool
    reason: str


@dataclass(frozen=True)
class IntentSpec:
    """A semantic security property attached to a scanner check."""

    check_id: str
    title: str
    property_text: str          # the intent, in prose, for the codebook
    predicate: Callable[[PolicyDocument], IntentResult]

    def evaluate(self, doc: PolicyDocument) -> IntentResult:
        return self.predicate(doc)


# --------------------------------------------------------------------------
# Predicates
# --------------------------------------------------------------------------

def _no_wildcard_resource(doc: PolicyDocument) -> IntentResult:
    """No Allow statement may grant an unbounded resource set."""
    offenders = []
    for s in doc.statements:
        if not s.is_allow:
            continue
        for r in s.resources:
            if r.strip() == "*":
                # A scoping condition genuinely bounds the grant; anything else
                # leaves the unbounded reach intact.
                if s.scoping:
                    continue
                offenders.append(s.sid or f"<{s.effect} {','.join(s.actions) or '*'}>")
                break
    if offenders:
        return IntentResult(
            True,
            f"unbounded Resource grant survives in statement(s): {', '.join(offenders)}",
        )
    return IntentResult(False, "no unbounded Resource grant on an Allow statement")


def _no_admin_wildcard(doc: PolicyDocument) -> IntentResult:
    """No Allow statement may grant Action:* on Resource:* (full admin)."""
    for s in doc.statements:
        if not s.is_allow or s.scoping:
            continue
        if any(a.strip() == "*" for a in s.actions) and any(
            r.strip() == "*" for r in s.resources
        ):
            return IntentResult(True, "full administrative grant (Action:* on Resource:*) present")
    return IntentResult(False, "no full administrative grant")


def _no_service_wildcard_on_all_resources(doc: PolicyDocument) -> IntentResult:
    """No Allow may pair a service-wide action wildcard with Resource:*."""
    for s in doc.statements:
        if not s.is_allow or s.scoping:
            continue
        wide_action = any(a.endswith(":*") or a.strip() == "*" for a in s.actions)
        wide_res = any(r.strip() == "*" for r in s.resources)
        if wide_action and wide_res:
            acts = ", ".join(a for a in s.actions if a.endswith(":*") or a == "*")
            return IntentResult(True, f"service-wide grant {acts} on Resource:*")
    return IntentResult(False, "no service-wide action paired with unbounded resource")


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

SPECS: dict[str, IntentSpec] = {}


def register(spec: IntentSpec) -> IntentSpec:
    SPECS[spec.check_id.upper()] = spec
    return spec


register(IntentSpec(
    check_id="CKV2_AWS_11",
    title="No wildcard Resource grant in IAM policy",
    property_text=(
        "After the repair, no IAM Allow statement in the module may grant any "
        "principal access to an unbounded resource set (Resource: \"*\") at any "
        "position, unless bounded by a scoping condition."
    ),
    predicate=_no_wildcard_resource,
))

register(IntentSpec(
    check_id="CKV_AWS_1",
    title="No full administrative privileges",
    property_text=(
        "After the repair, no IAM Allow statement may grant Action:* on "
        "Resource:* without a scoping condition."
    ),
    predicate=_no_admin_wildcard,
))

register(IntentSpec(
    check_id="CKV_AWS_63",
    title="No service-wide action wildcard on all resources",
    property_text=(
        "After the repair, no IAM Allow statement may pair a service-wide "
        "action wildcard (e.g. s3:*) with an unbounded resource set."
    ),
    predicate=_no_service_wildcard_on_all_resources,
))


def lookup(check_id: str) -> Optional[IntentSpec]:
    return SPECS.get((check_id or "").upper())


def has_intent(check_id: str) -> bool:
    return lookup(check_id) is not None
