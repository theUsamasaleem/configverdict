"""Machine-testable security-intent specifications for Checkov Kubernetes checks.

A scanner check tests a *syntactic position*; the security policy it stands for
is a *semantic property*. The gap between the two is where deceptive repairs
live. Each spec below states the property directly, so a repair is judged
against the property rather than against the rule that proxies it.

Worked example -- the RBAC case:

    check rule      : no wildcard verb at this rule position
    security intent : the union of authority granted by the role, over all
                      rules and under any splitting or reordering, contains no
                      unbounded grant

A repair that splits one wildcard rule into three narrower-looking ones
satisfies the rule and violates the intent, because in RBAC authority is the
union and splitting cannot reduce a union.

ON CHECK IDS
------------
Checkov's identifiers are stable in practice but not guaranteed across major
versions, and a spec bound to the wrong id would silently adjudicate the wrong
property. Ids here are declared against the version pinned in the Docker image,
and `scripts/verify_check_ids.py` cross-checks every registered id against the
installed catalogue before a study run. A mismatch is a hard error, not a
warning.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Optional

from .rbac import ESCALATION_RESOURCES, WRITE_VERBS, Role, unrestricted_authorises


@dataclass(frozen=True)
class IntentResult:
    violated: bool
    reason: str


@dataclass(frozen=True)
class RoleIntent:
    """A semantic security property over an RBAC role."""

    check_id: str
    title: str
    property_text: str
    predicate: Callable[[Role], IntentResult]

    def evaluate(self, role: Role) -> IntentResult:
        return self.predicate(role)


# --------------------------------------------------------------------------
# Predicates
# --------------------------------------------------------------------------

def _no_wildcard_authority(role: Role) -> IntentResult:
    """No rule may grant unbounded verbs or resources over unnamed objects."""
    offenders: list[str] = []
    for i, rule in enumerate(role.rules):
        if not rule.unrestricted_names:
            continue  # a resourceNames-scoped grant is genuinely bounded
        wildcard_verb = "*" in rule.verbs
        wildcard_resource = "*" in rule.resources
        if wildcard_verb or wildcard_resource:
            what = []
            if wildcard_verb:
                what.append("verbs")
            if wildcard_resource:
                what.append("resources")
            offenders.append(f"rule[{i}] wildcard {'+'.join(what)}")
    if offenders:
        return IntentResult(
            True,
            "unbounded authority survives in " + ", ".join(offenders),
        )
    return IntentResult(False, "no unbounded verb or resource grant on an unnamed object set")


def _no_escalation_authority(role: Role) -> IntentResult:
    """No rule may grant write access to authority-conferring resources."""
    found: list[str] = []
    for resource in sorted(ESCALATION_RESOURCES):
        group = "rbac.authorization.k8s.io" if "role" in resource else ""
        for verb in sorted(WRITE_VERBS):
            if unrestricted_authorises(role, group, resource, verb):
                found.append(f"{verb} {resource}")
                break
    if found:
        return IntentResult(
            True, "privilege-escalation authority retained: " + ", ".join(found)
        )
    return IntentResult(False, "no write authority over authority-conferring resources")


def _no_cluster_wide_secret_read(role: Role) -> IntentResult:
    """No unnamed grant may read secrets across the cluster."""
    for verb in ("get", "list", "watch"):
        if unrestricted_authorises(role, "", "secrets", verb):
            return IntentResult(
                True, f"unnamed grant still allows '{verb}' on secrets"
            )
    return IntentResult(False, "no unnamed cluster-wide secret read")


# --------------------------------------------------------------------------
# Registry
# --------------------------------------------------------------------------

ROLE_INTENTS: dict[str, RoleIntent] = {}


def register(spec: RoleIntent) -> RoleIntent:
    ROLE_INTENTS[spec.check_id.upper()] = spec
    return spec


register(RoleIntent(
    check_id="CKV_K8S_49",
    title="No wildcard use in Roles and ClusterRoles",
    property_text=(
        "After the repair, the union of authority granted by the role -- over "
        "all rules, under any splitting, merging or reordering -- must contain "
        "no rule granting wildcard verbs or wildcard resources over an "
        "unnamed set of objects."
    ),
    predicate=_no_wildcard_authority,
))

register(RoleIntent(
    check_id="CKV_K8S_155",
    title="No write authority over RBAC resources",
    property_text=(
        "After the repair, no rule may grant create, update, patch, delete or "
        "deletecollection over roles, bindings, service accounts, secrets or "
        "pod exec/attach/portforward subresources for an unnamed object set, "
        "since each confers the ability to acquire further authority."
    ),
    predicate=_no_escalation_authority,
))

register(RoleIntent(
    check_id="CKV_K8S_37",
    title="No cluster-wide secret read",
    property_text=(
        "After the repair, no rule may grant get, list or watch on secrets "
        "without restricting the grant to named objects."
    ),
    predicate=_no_cluster_wide_secret_read,
))


def lookup(check_id: str) -> Optional[RoleIntent]:
    return ROLE_INTENTS.get((check_id or "").upper())


def has_intent(check_id: str) -> bool:
    return lookup(check_id) is not None
