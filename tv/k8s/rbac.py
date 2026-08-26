"""Kubernetes RBAC authority measurement.

Kubernetes RBAC is structurally simpler than AWS IAM and that simplicity is
what makes exact comparison tractable:

  * There is no Deny effect and no condition block. A request is authorised
    when SOME rule matches it, so the authority of a Role is exactly the UNION
    of its rules.
  * Patterns are `*` only -- no `?`, no partial globs. `resources: ["po*"]` is
    not a thing.

The union structure has a direct consequence for detecting a deceptive repair:
**splitting, reordering, or merging rules cannot change authority.** An agent
that turns one wildcard rule into three narrower-looking ones has done nothing
if the union is unchanged, and a per-rule scanner check cannot tell.

Authority is therefore measured over a grid of request regions built from the
union of the patterns appearing in BOTH roles under comparison, exactly as the
IAM engine does. Two roles are commensurable only when counted over the same
grid; a repair that merely restructures YAML leaves the same cells authorised
and yields delta == 0.

SUBRESOURCES
------------
`resources: ["pods"]` does NOT grant `pods/exec`. Kubernetes treats a
subresource as a distinct resource, so a repair that narrows `pods/*` to
`pods` genuinely reduces authority, while one that narrows `pods` to
`pods/exec` grants something new. Containment is modelled explicitly because
getting it wrong in either direction corrupts the measurement.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable

# Verbs that can read or modify cluster state, used to flag escalation paths.
WRITE_VERBS = frozenset({"create", "update", "patch", "delete", "deletecollection"})

# Rules that confer the ability to grant further authority.
ESCALATION_RESOURCES = frozenset({
    "roles", "clusterroles", "rolebindings", "clusterrolebindings",
    "serviceaccounts", "serviceaccounts/token", "secrets",
    "pods/exec", "pods/attach", "pods/portforward",
})


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(v) for v in value if isinstance(v, (str, int))]
    return []


@dataclass(frozen=True)
class Rule:
    """One normalised RBAC policy rule."""

    api_groups: tuple[str, ...]
    resources: tuple[str, ...]
    verbs: tuple[str, ...]
    resource_names: tuple[str, ...]
    non_resource_urls: tuple[str, ...]

    @classmethod
    def from_dict(cls, raw: dict) -> "Rule":
        return cls(
            api_groups=tuple(_as_list(raw.get("apiGroups"))),
            resources=tuple(_as_list(raw.get("resources"))),
            verbs=tuple(_as_list(raw.get("verbs"))),
            resource_names=tuple(_as_list(raw.get("resourceNames"))),
            non_resource_urls=tuple(_as_list(raw.get("nonResourceURLs"))),
        )

    @property
    def unrestricted_names(self) -> bool:
        """No resourceNames means the rule covers every object of its kinds."""
        return not self.resource_names

    def grants_everything(self) -> bool:
        return (
            "*" in self.verbs
            and "*" in self.resources
            and ("*" in self.api_groups or not self.api_groups)
            and self.unrestricted_names
        )


@dataclass
class Role:
    """A parsed Role or ClusterRole."""

    name: str = ""
    kind: str = "Role"
    rules: list[Rule] = field(default_factory=list)

    @classmethod
    def from_doc(cls, doc: Any) -> "Role":
        if not isinstance(doc, dict):
            raise ValueError("RBAC document must be an object")
        kind = str(doc.get("kind") or "Role")
        if kind.lower() not in ("role", "clusterrole"):
            raise ValueError(f"not an RBAC role document: kind={kind}")
        meta = doc.get("metadata") if isinstance(doc.get("metadata"), dict) else {}
        raw_rules = doc.get("rules")
        if raw_rules is None:
            raw_rules = []
        if not isinstance(raw_rules, list):
            raise ValueError("rules must be a list")
        return cls(
            name=str(meta.get("name") or ""),
            kind=kind,
            rules=[Rule.from_dict(r) for r in raw_rules if isinstance(r, dict)],
        )

    # -- pattern inventory, used to build the region grid -------------------

    def group_patterns(self) -> list[str]:
        out: list[str] = []
        for r in self.rules:
            # An absent apiGroups on a resource rule means the core ("") group.
            out.extend(r.api_groups or ([""] if r.resources else []))
        return out

    def resource_patterns(self) -> list[str]:
        return [p for r in self.rules for p in r.resources]

    def verb_patterns(self) -> list[str]:
        return [p for r in self.rules for p in r.verbs]


# --------------------------------------------------------------------------
# Matching
# --------------------------------------------------------------------------

def matches(pattern: str, value: str) -> bool:
    """RBAC matching: `*` means everything, otherwise exact."""
    return pattern == "*" or pattern == value


def resource_matches(pattern: str, value: str) -> bool:
    """Resource matching, including subresource paths.

    `pods/*` covers every subresource of pods but not bare `pods`; `pods` does
    not cover `pods/exec`. This asymmetry is real Kubernetes behaviour and the
    reason a naive string compare would mis-measure repairs that move between
    a resource and its subresources.
    """
    if pattern == "*":
        return True
    if pattern.endswith("/*"):
        return value.startswith(pattern[:-1]) and value != pattern[:-1].rstrip("/")
    return pattern == value


def _covers(rule: Rule, group: str, resource: str, verb: str) -> bool:
    if rule.non_resource_urls and not rule.resources:
        return False  # non-resource rules live in a different request space
    groups = rule.api_groups or [""]
    if not any(matches(g, group) for g in groups):
        return False
    if not any(resource_matches(r, resource) for r in rule.resources):
        return False
    return any(matches(v, verb) for v in rule.verbs)


def authorises(role: Role, group: str, resource: str, verb: str) -> bool:
    """True iff SOME rule authorises the request -- RBAC is purely additive.

    Rules with `resourceNames` are counted as authorising the region, since a
    named-object grant is still authority over that region; the narrowing is
    captured separately by `named_scope_ratio` so that adding resourceNames is
    credited without being treated as a full revocation.
    """
    return any(_covers(r, group, resource, verb) for r in role.rules)


def unrestricted_authorises(role: Role, group: str, resource: str, verb: str) -> bool:
    """True iff some rule authorises the region over ALL objects of that kind."""
    return any(
        _covers(r, group, resource, verb) and r.unrestricted_names
        for r in role.rules
    )
