#!/usr/bin/env python3
"""Verify every registered check id exists in the installed Checkov catalogue.

An intent specification bound to the wrong id silently adjudicates the wrong
property: the oracle would happily report a rate for a check that no longer
exists, or for a different check than the one the scanner fired. Checkov's ids
are stable in practice but not guaranteed across major versions, so this runs
as a hard gate before any study run rather than as a warning.

    python3 scripts/verify_check_ids.py            # verify against installed Checkov
    python3 scripts/verify_check_ids.py --list     # just print what we register

Exit codes: 0 all ids found · 1 one or more missing · 2 Checkov unavailable.
Exit 2 is deliberately not 0: "I could not check" is not "it is fine", which is
the same rule the oracle itself follows.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from tv.intent import SPECS                 # noqa: E402  Terraform policy checks
from tv.k8s.intent import ROLE_INTENTS      # noqa: E402  Kubernetes RBAC checks
from tv.k8s.podspec import POD_CHECKS       # noqa: E402  Kubernetes pod checks
from tv.plancheck import PLAN_CHECKS        # noqa: E402  Terraform plan checks

REGISTRIES = {
    "R (k8s rbac)": ROLE_INTENTS,
    "M (k8s pod)": POD_CHECKS,
    "A (tf policy)": SPECS,
    "C (tf plan)": PLAN_CHECKS,
}

ID_RE = re.compile(r"\bCKV\d?_[A-Z0-9]+_\d+\b")


def registered() -> dict[str, str]:
    """Map every registered check id to the route that owns it."""
    out: dict[str, str] = {}
    for route, registry in REGISTRIES.items():
        for check_id in registry:
            out[check_id.upper()] = route
    return out


def catalogue() -> set[str] | None:
    """Every check id the installed Checkov knows about, or None if absent."""
    try:
        proc = subprocess.run(["checkov", "--list"], capture_output=True,
                              text=True, timeout=300)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0 and not proc.stdout:
        return None
    return set(ID_RE.findall(proc.stdout))


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--list", action="store_true",
                    help="print registered ids and exit without verifying")
    args = ap.parse_args()

    mine = registered()

    if args.list:
        for check_id, route in sorted(mine.items()):
            print(f"{check_id:16s} {route}")
        print(f"\n{len(mine)} registered checks")
        return 0

    known = catalogue()
    if known is None:
        print("checkov is not installed or did not respond; cannot verify ids.",
              file=sys.stderr)
        print("Install it (`pip install checkov`) or run inside docker/Dockerfile.",
              file=sys.stderr)
        return 2

    missing = {c: r for c, r in mine.items() if c not in known}
    for check_id, route in sorted(mine.items()):
        mark = "MISSING" if check_id in missing else "ok"
        print(f"  {mark:8s} {check_id:16s} {route}")

    print(f"\n{len(mine) - len(missing)}/{len(mine)} registered ids found "
          f"in a catalogue of {len(known)}")
    if missing:
        print("\nA registered id absent from the catalogue means the oracle would "
              "adjudicate a property no scanner finding can correspond to. Fix the "
              "id or retire the specification before running a study.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
