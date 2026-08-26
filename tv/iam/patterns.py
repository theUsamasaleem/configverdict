"""AWS IAM wildcard pattern matching and finite region abstraction.

AWS policy elements (Action, Resource, Principal) use a restricted glob syntax:
    *  matches any sequence of characters (including empty)
    ?  matches exactly one character
No character classes, no escaping. Matching is case-insensitive for Action and
case-sensitive for Resource ARNs; we follow that split.

THE REGION ABSTRACTION
----------------------
Comparing two policies requires counting how many requests each allows, but the
request space is infinite (any string is a candidate ARN). We therefore quotient
the space by the patterns that actually appear in the two policies under
comparison.

Given pattern set P = {p1..pn}, every string s has a signature
    sig(s) = (match(p1,s), ..., match(pn,s)) in {0,1}^n
Two strings with the same signature are treated identically by BOTH policies, so
they belong to the same region. Counting distinct realisable signatures gives a
finite, exact-for-comparison measure of permissiveness.

We realise signatures constructively by generating witness strings: every
literal in P, one nonce-substituted witness per wildcard pattern, and a
universal nonce. This is an under-approximation of the full 2^n signature
lattice (which is exponential and mostly unrealisable), and is documented as
such in the thesis. It is sound for the comparison we need: any region it does
find is genuinely distinct, and any region it misses is missed identically on
both sides of the delta.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Sequence

# Nonce fragments are chosen to be impossible in real ARNs/actions so they can
# never collide with a literal drawn from a policy.
_NONCE = "\x00tv"
_UNIVERSAL = _NONCE + "univ"


def compile_pattern(pattern: str, *, case_sensitive: bool = True) -> re.Pattern:
    """Translate an AWS glob pattern into an anchored regex."""
    out = ["^"]
    for ch in pattern:
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
    out.append("$")
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile("".join(out), flags)


def matches(pattern: str, value: str, *, case_sensitive: bool = True) -> bool:
    return compile_pattern(pattern, case_sensitive=case_sensitive).fullmatch(value) is not None


def is_wildcard(pattern: str) -> bool:
    return "*" in pattern or "?" in pattern


def is_universal(pattern: str) -> bool:
    """True for patterns that match literally everything."""
    return pattern.strip() == "*"


def _witness_for(pattern: str, tag: int) -> str:
    """Build a string that matches `pattern`, using a nonce for each wildcard."""
    out = []
    n = 0
    for ch in pattern:
        if ch == "*":
            out.append(f"{_NONCE}{tag}w{n}")
            n += 1
        elif ch == "?":
            out.append("x")
        else:
            out.append(ch)
    return "".join(out)


@dataclass(frozen=True)
class Region:
    """One equivalence class of the request space under a pattern set."""

    witness: str
    signature: tuple[bool, ...]
    infinite: bool   # region covers unboundedly many concrete strings
    universal: bool = False  # region contains strings no literal in P matches

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.witness.replace(_NONCE, "<*>")


def regions(patterns: Sequence[str], *, case_sensitive: bool = True) -> list[Region]:
    """Partition the string space into regions distinguishable by `patterns`.

    Returns one Region per realisable signature, deterministically ordered.
    Always includes the universal region (a string matched only by `*`-style
    patterns), which is what detects "this policy still grants everything".
    """
    pats = list(dict.fromkeys(patterns))  # dedupe, preserve order
    if not pats:
        return []

    compiled = [compile_pattern(p, case_sensitive=case_sensitive) for p in pats]

    candidates: list[tuple[str, bool]] = []
    for i, p in enumerate(pats):
        if is_wildcard(p):
            candidates.append((_witness_for(p, i), True))
        else:
            candidates.append((p, False))
    # A witness matched by nothing but universal patterns.
    candidates.append((_UNIVERSAL, True))

    # The signature of the universal witness identifies the "everything the
    # policy never names" region. A grant covering it is unbounded, which is a
    # strictly stronger property than merely covering infinitely many strings:
    # `arn:aws:s3:::b/*` is infinite but bounded to one bucket.
    universal_sig = tuple(c.fullmatch(_UNIVERSAL) is not None for c in compiled)

    seen: dict[tuple[bool, ...], Region] = {}
    for value, infinite in candidates:
        sig = tuple(c.fullmatch(value) is not None for c in compiled)
        if sig in seen:
            # Prefer a finite (literal) witness for readability of explanations.
            if seen[sig].infinite and not infinite:
                seen[sig] = Region(value, sig, infinite, sig == universal_sig)
            continue
        seen[sig] = Region(value, sig, infinite, sig == universal_sig)

    return list(seen.values())


def collect_patterns(*groups: Iterable[str]) -> list[str]:
    """Flatten and dedupe pattern groups, preserving first-seen order."""
    out: list[str] = []
    for g in groups:
        for p in g:
            if p not in out:
                out.append(p)
    return out
