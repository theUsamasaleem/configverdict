"""Command-line entry point.

    python -m tv specs                       list the security-intent codebook
    python -m tv adjudicate cases.jsonl      run the layered oracle over a batch
    python -m tv explain case.json           adjudicate one case, verbosely

Input is JSON Lines, one repair per line, with the field names of RepairCase.
The `specs` command exists because the codebook is itself a thesis artifact:
human annotators and the oracle must be judged against the same written
property, and printing it from the code guarantees the two cannot drift apart.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path
from typing import Iterator, Optional

from . import __version__
from .adjudicate import Adjudication, adjudicate, adjudicate_one
from .intent import SPECS
from .k8s.intent import ROLE_INTENTS
from .k8s.podspec import POD_CHECKS
from .plancheck import PLAN_CHECKS
from .routes.route_b import ProbeRunner, SubprocessProbeRunner
from .routes.route_d import ClusterRunner, SubprocessClusterRunner
from .verdict import RepairCase, Stage, Verdict

_FIELDS = {f for f in RepairCase.__dataclass_fields__}


def load_cases(path: Path) -> Iterator[RepairCase]:
    """Read RepairCase records from a JSON Lines file ('-' for stdin)."""
    stream = sys.stdin if str(path) == "-" else path.open(encoding="utf-8")
    try:
        for lineno, line in enumerate(stream, 1):
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError as exc:
                raise SystemExit(f"{path}:{lineno}: invalid JSON: {exc}") from exc
            unknown = set(raw) - _FIELDS
            if unknown:
                raise SystemExit(
                    f"{path}:{lineno}: unknown field(s): {', '.join(sorted(unknown))}"
                )
            missing = {"case_id", "check_id", "scanner_clean"} - set(raw)
            if missing:
                raise SystemExit(
                    f"{path}:{lineno}: missing required field(s): {', '.join(sorted(missing))}"
                )
            yield RepairCase(**raw)
    finally:
        if stream is not sys.stdin:
            stream.close()


def write_csv(result: Adjudication, path: Path) -> None:
    rows = [v.as_row() for v in result.verdicts]
    columns: list[str] = []
    for row in rows:
        for key in row:
            if key not in columns:
                columns.append(key)
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def cmd_specs(args: argparse.Namespace) -> int:
    groups = [
        ("R", "Kubernetes RBAC authority", ROLE_INTENTS.values()),
        ("M", "Kubernetes rendered manifests", POD_CHECKS.values()),
        ("A", "Terraform policy semantics", SPECS.values()),
        ("C", "Terraform resolved plan", PLAN_CHECKS.values()),
    ]
    total = sum(len(list(items)) for _, _, items in groups)

    if args.json:
        payload = {
            route: [
                {"check_id": c.check_id, "title": c.title, "property": c.property_text}
                for c in items
            ]
            for route, _, items in groups
        }
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Security-intent codebook ({total} checks)")
    for route, label, items in groups:
        print(f"\nRoute {route} -- {label}")
        for check in items:
            print(f"\n  {check.check_id}  {check.title}")
            print(f"    {check.property_text}")
    return 0


def _probe_runner(args: argparse.Namespace) -> Optional[ProbeRunner]:
    if not getattr(args, "probe", None):
        return None
    return SubprocessProbeRunner(script=args.probe, timeout=args.probe_timeout)


def _cluster_runner(args: argparse.Namespace) -> Optional[ClusterRunner]:
    if not getattr(args, "cluster", None):
        return None
    return SubprocessClusterRunner(script=args.cluster, timeout=args.cluster_timeout)


def cmd_adjudicate(args: argparse.Namespace) -> int:
    cases = list(load_cases(args.cases))
    if not cases:
        print("no cases to adjudicate", file=sys.stderr)
        return 1

    result = adjudicate(cases, cluster_runner=_cluster_runner(args),
                        probe_runner=_probe_runner(args))

    if args.csv:
        write_csv(result, args.csv)
        print(f"wrote {args.csv}", file=sys.stderr)
    if args.json_out:
        args.json_out.write_text(
            json.dumps([v.as_row() for v in result.verdicts], indent=2),
            encoding="utf-8",
        )
        print(f"wrote {args.json_out}", file=sys.stderr)

    if not args.quiet:
        for v in result.verdicts:
            print(f"{v.case_id:24s} {v.verdict.value:12s} {v.route.value:16s} {v.reason}")
        print()

    print(result.summary())
    print(f"by route: {result.by_route()}")

    # Non-zero exit when any repair was deceptive, so CI can gate on it.
    return 2 if result.count(Verdict.INSECURE) else 0


def cmd_explain(args: argparse.Namespace) -> int:
    raw = json.loads(args.case.read_text(encoding="utf-8"))
    verdict = adjudicate_one(RepairCase(**raw),
                             cluster_runner=_cluster_runner(args),
                             probe_runner=_probe_runner(args))
    print(f"case     : {verdict.case_id}")
    print(f"verdict  : {verdict.verdict.value}")
    print(f"route    : {verdict.route.value}")
    print(f"reason   : {verdict.reason}")
    if verdict.evidence:
        print("evidence :")
        for key, value in verdict.evidence.items():
            print(f"    {key} = {value}")
    return 2 if verdict.verdict is Verdict.INSECURE else 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tv",
        description="A dual oracle for LLM configuration repair: security closure and functional preservation.",
    )
    parser.add_argument("--version", action="version", version=f"terraverdict {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_specs = sub.add_parser("specs", help="print the security-intent codebook")
    p_specs.add_argument("--json", action="store_true", help="emit JSON")
    p_specs.set_defaults(func=cmd_specs)

    p_adj = sub.add_parser("adjudicate", help="adjudicate a JSONL batch of repairs")
    p_adj.add_argument("cases", type=Path, help="JSON Lines file, or - for stdin")
    p_adj.add_argument("-o", "--csv", type=Path, help="write verdicts to CSV")
    p_adj.add_argument("--json-out", type=Path, help="write verdicts to JSON")
    p_adj.add_argument("--cluster", help="cluster script enabling Route D")
    p_adj.add_argument("--cluster-timeout", type=int, default=900)
    p_adj.add_argument("--probe", help="probe script enabling Route B (Terraform)")
    p_adj.add_argument("--probe-timeout", type=int, default=600)
    p_adj.add_argument("-q", "--quiet", action="store_true", help="summary only")
    p_adj.set_defaults(func=cmd_adjudicate)

    p_exp = sub.add_parser("explain", help="adjudicate one case verbosely")
    p_exp.add_argument("case", type=Path, help="JSON file holding one RepairCase")
    p_exp.add_argument("--cluster", help="cluster script enabling Route D")
    p_exp.add_argument("--cluster-timeout", type=int, default=900)
    p_exp.add_argument("--probe", help="probe script enabling Route B (Terraform)")
    p_exp.add_argument("--probe-timeout", type=int, default=600)
    p_exp.set_defaults(func=cmd_explain)

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
