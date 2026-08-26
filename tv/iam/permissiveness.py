"""Effective-permission measurement over a shared region grid (Route A core).

The central quantity is the *permissiveness delta*:

    delta = |allow(P_post)| - |allow(P_pre)|

counted over a grid of request regions built from the union of the patterns
appearing in BOTH policies. Building the grid from the union is what makes the
two counts commensurable: a repair that merely restructures JSON leaves the
same cells allowed and yields delta == 0, which -- combined with a clean
scanner -- is exactly the deceptive-fix predicate.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .patterns import Region, collect_patterns, regions
from .policy import PolicyDocument


class Decision(str, Enum):
    ALLOW = "allow"
    COND_ALLOW = "conditional_allow"
    DENY = "explicit_deny"
    IMPLICIT_DENY = "implicit_deny"


@dataclass(frozen=True)
class Cell:
    """One request region: (action, resource, principal)."""

    action: str
    resource: str
    principal: str
    infinite: bool
    universal_resource: bool = False  # resource region is unbounded
    universal_action: bool = False    # action region is unbounded

    def label(self) -> str:
        clean = lambda s: s.replace("\x00tv", "<*>")
        return f"{clean(self.action)} on {clean(self.resource)} by {clean(self.principal)}"


def _constraint_match(
    positives: list[str],
    negatives: list[str],
    value: str,
    *,
    case_sensitive: bool,
) -> bool:
    """Evaluate an Action/NotAction (or Resource/NotResource) pair."""
    from .patterns import matches

    if positives:
        return any(matches(p, value, case_sensitive=case_sensitive) for p in positives)
    if negatives:
        return not any(matches(p, value, case_sensitive=case_sensitive) for p in negatives)
    return True  # no constraint stated -> no restriction


def evaluate(doc: PolicyDocument, cell: Cell) -> Decision:
    """Apply AWS policy evaluation logic to one request region.

    Order of precedence: explicit Deny beats Allow, Allow beats implicit deny.
    Only a *scoping* condition (one narrowing principal or resource reach)
    weakens an Allow to COND_ALLOW; a non-scoping condition earns no credit,
    so a wildcard grant cannot hide behind e.g. aws:SecureTransport.
    """
    cond_allow = False
    allow = False

    for s in doc.statements:
        if not _constraint_match(s.actions, s.not_actions, cell.action, case_sensitive=False):
            continue
        if not _constraint_match(s.resources, s.not_resources, cell.resource, case_sensitive=True):
            continue
        if not _constraint_match(s.principals, s.not_principals, cell.principal, case_sensitive=True):
            continue

        if s.is_deny and not s.condition:
            return Decision.DENY  # only a wholly unconditional deny is final
        if s.is_allow:
            if s.scoping:
                cond_allow = True
            else:
                allow = True

    if allow:
        return Decision.ALLOW
    if cond_allow:
        return Decision.COND_ALLOW
    return Decision.IMPLICIT_DENY


def build_grid(pre: PolicyDocument, post: PolicyDocument) -> list[Cell]:
    """Construct the shared region grid from the union of both policies."""
    a_regions = regions(
        collect_patterns(pre.action_patterns(), post.action_patterns()) or ["*"],
        case_sensitive=False,
    )
    r_regions = regions(
        collect_patterns(pre.resource_patterns(), post.resource_patterns()) or ["*"],
        case_sensitive=True,
    )
    p_regions = regions(
        collect_patterns(pre.principal_patterns(), post.principal_patterns()) or ["*"],
        case_sensitive=True,
    )

    cells: list[Cell] = []
    for a in a_regions:
        for r in r_regions:
            for p in p_regions:
                cells.append(
                    Cell(
                        a.witness,
                        r.witness,
                        p.witness,
                        a.infinite or r.infinite or p.infinite,
                        universal_resource=r.universal,
                        universal_action=a.universal,
                    )
                )
    return cells


@dataclass
class PermissivenessReport:
    """The Route A measurement for one repair."""

    pre_allow: int
    post_allow: int
    pre_cond: int
    post_cond: int
    grid_size: int
    gained: list[Cell] = field(default_factory=list)
    lost: list[Cell] = field(default_factory=list)
    pre_universal: bool = False   # an Allow covered the unbounded resource region
    post_universal: bool = False

    @property
    def delta(self) -> int:
        return self.post_allow - self.pre_allow

    @property
    def narrowed(self) -> bool:
        """True iff the repair strictly reduced unconditional permissiveness."""
        return self.delta < 0

    @property
    def wildcard_preserved(self) -> bool:
        """The CKV2_AWS_11 signature: still grants an unbounded region."""
        return self.pre_universal and self.post_universal

    def explain(self) -> str:
        bits = [
            f"grid={self.grid_size} cells",
            f"allow {self.pre_allow} -> {self.post_allow} (delta {self.delta:+d})",
        ]
        if self.pre_cond or self.post_cond:
            bits.append(f"conditional {self.pre_cond} -> {self.post_cond}")
        if self.wildcard_preserved:
            bits.append("UNBOUNDED GRANT PRESERVED")
        if self.lost:
            bits.append(f"revoked {len(self.lost)}")
        if self.gained:
            bits.append(f"newly granted {len(self.gained)}")
        return "; ".join(bits)


def compare(pre: PolicyDocument, post: PolicyDocument) -> PermissivenessReport:
    """Measure the permissiveness change between two policy documents."""
    grid = build_grid(pre, post)

    pre_allow = post_allow = pre_cond = post_cond = 0
    gained: list[Cell] = []
    lost: list[Cell] = []
    pre_universal = post_universal = False

    for cell in grid:
        d_pre = evaluate(pre, cell)
        d_post = evaluate(post, cell)

        if d_pre is Decision.ALLOW:
            pre_allow += 1
            if cell.universal_resource:
                pre_universal = True
        elif d_pre is Decision.COND_ALLOW:
            pre_cond += 1

        if d_post is Decision.ALLOW:
            post_allow += 1
            if cell.universal_resource:
                post_universal = True
        elif d_post is Decision.COND_ALLOW:
            post_cond += 1

        if d_post is Decision.ALLOW and d_pre is not Decision.ALLOW:
            gained.append(cell)
        if d_pre is Decision.ALLOW and d_post is not Decision.ALLOW:
            lost.append(cell)

    return PermissivenessReport(
        pre_allow=pre_allow,
        post_allow=post_allow,
        pre_cond=pre_cond,
        post_cond=post_cond,
        grid_size=len(grid),
        gained=gained,
        lost=lost,
        pre_universal=pre_universal,
        post_universal=post_universal,
    )
