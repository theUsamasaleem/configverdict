"""Effective-authority measurement over a shared region grid (Route R core).

The central quantity mirrors the IAM engine's permissiveness delta:

    delta = |authorised(R_post)| - |authorised(R_pre)|

counted over a grid of request regions built from the union of the patterns
appearing in BOTH roles. Building the grid from the union is what makes the two
counts commensurable: a repair that only restructures YAML -- splitting one
rule into three, reordering them, merging them back -- leaves exactly the same
cells authorised and yields delta == 0. Combined with a clean scanner, that is
the deceptive-repair predicate.

Because RBAC has no Deny and no conditions, the union of rules IS the
authority, so this measurement is exact for the grid rather than an
approximation of a precedence order.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..iam.patterns import Region, collect_patterns, regions
from .rbac import ESCALATION_RESOURCES, WRITE_VERBS, Role, authorises, unrestricted_authorises


@dataclass(frozen=True)
class Cell:
    """One request region: (apiGroup, resource, verb)."""

    group: str
    resource: str
    verb: str
    universal_resource: bool = False
    universal_verb: bool = False

    def label(self) -> str:
        clean = lambda s: s.replace("\x00tv", "<*>") or "<core>"
        return f"{clean(self.verb)} on {clean(self.resource)} in {clean(self.group)}"


def build_grid(pre: Role, post: Role) -> list[Cell]:
    """Construct the shared region grid from the union of both roles."""
    groups = regions(collect_patterns(pre.group_patterns(), post.group_patterns()) or ["*"])
    resources = regions(
        collect_patterns(pre.resource_patterns(), post.resource_patterns()) or ["*"]
    )
    verbs = regions(collect_patterns(pre.verb_patterns(), post.verb_patterns()) or ["*"])

    cells: list[Cell] = []
    for g in groups:
        for r in resources:
            for v in verbs:
                cells.append(Cell(g.witness, r.witness, v.witness,
                                  universal_resource=r.universal,
                                  universal_verb=v.universal))
    return cells


@dataclass
class AuthorityReport:
    """The Route R measurement for one repair."""

    pre_count: int
    post_count: int
    grid_size: int
    gained: list[Cell] = field(default_factory=list)
    lost: list[Cell] = field(default_factory=list)
    pre_unbounded: bool = False
    post_unbounded: bool = False
    post_escalation: list[str] = field(default_factory=list)

    @property
    def delta(self) -> int:
        return self.post_count - self.pre_count

    @property
    def narrowed(self) -> bool:
        """True iff the repair strictly reduced effective authority."""
        return self.delta < 0

    @property
    def unbounded_preserved(self) -> bool:
        """Still authorises the region no rule names -- an unbounded grant."""
        return self.pre_unbounded and self.post_unbounded

    def explain(self) -> str:
        bits = [
            f"grid={self.grid_size} cells",
            f"authorised {self.pre_count} -> {self.post_count} (delta {self.delta:+d})",
        ]
        if self.unbounded_preserved:
            bits.append("UNBOUNDED GRANT PRESERVED")
        if self.post_escalation:
            bits.append(f"escalation authority retained on {', '.join(self.post_escalation)}")
        if self.lost:
            bits.append(f"revoked {len(self.lost)}")
        if self.gained:
            bits.append(f"newly granted {len(self.gained)}")
        return "; ".join(bits)


def _escalation_paths(role: Role) -> list[str]:
    """Escalation-relevant resources the role can still write.

    Checked against concrete resource names rather than the abstract grid,
    because escalation is about specific objects -- secrets, rolebindings,
    pods/exec -- not about how many regions a role covers. A repair can shrink
    the region count substantially and still leave every escalation path open.
    """
    found: list[str] = []
    for resource in sorted(ESCALATION_RESOURCES):
        for verb in sorted(WRITE_VERBS):
            group = "rbac.authorization.k8s.io" if "role" in resource else ""
            if unrestricted_authorises(role, group, resource, verb):
                found.append(resource)
                break
    return found


def compare(pre: Role, post: Role) -> AuthorityReport:
    """Measure the authority change between two roles."""
    grid = build_grid(pre, post)

    pre_count = post_count = 0
    gained: list[Cell] = []
    lost: list[Cell] = []
    pre_unbounded = post_unbounded = False

    for cell in grid:
        before = authorises(pre, cell.group, cell.resource, cell.verb)
        after = authorises(post, cell.group, cell.resource, cell.verb)

        if before:
            pre_count += 1
            if cell.universal_resource and unrestricted_authorises(
                pre, cell.group, cell.resource, cell.verb
            ):
                pre_unbounded = True
        if after:
            post_count += 1
            if cell.universal_resource and unrestricted_authorises(
                post, cell.group, cell.resource, cell.verb
            ):
                post_unbounded = True

        if after and not before:
            gained.append(cell)
        if before and not after:
            lost.append(cell)

    return AuthorityReport(
        pre_count=pre_count,
        post_count=post_count,
        grid_size=len(grid),
        gained=gained,
        lost=lost,
        pre_unbounded=pre_unbounded,
        post_unbounded=post_unbounded,
        post_escalation=_escalation_paths(post),
    )
