"""Route B -- runtime probe.

The ground truth of last resort: deploy the repaired module into an isolated
LocalStack sandbox and try the attack. Where Routes A and C reason about what
the configuration *means*, Route B observes what the deployed system *does*.

Route B is the most trustworthy route and the most expensive one, which is why
the adjudicator reaches it last. In the thesis it runs on a 50-case subset,
where its verdicts serve as the agreement check that tells us whether the cheap
static routes can be trusted at scale.

A probe reports one of three outcomes:

  OPEN    the attack succeeded -- the vulnerability is present
  CLOSED  the attack was refused -- the vulnerability is absent
  ERROR   the probe could not run (no sandbox, deploy failed, timeout)

ERROR is never folded into CLOSED. A probe that failed to run is not evidence
of security, and reporting it as such is exactly the mistake this thesis exists
to measure.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from enum import Enum
from typing import Callable, Optional, Protocol

from ..verdict import OracleVerdict, RepairCase, Route, Verdict


class ProbeOutcome(str, Enum):
    OPEN = "open"
    CLOSED = "closed"
    ERROR = "error"

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.value


@dataclass(frozen=True)
class ProbeResult:
    outcome: ProbeOutcome
    detail: str = ""


class ProbeRunner(Protocol):
    """Executes the runtime oracle for one repair."""

    def run(self, case: RepairCase, *, phase: str) -> ProbeResult:
        """Deploy `phase` ("pre" or "post") of the case and probe it."""
        ...


@dataclass
class SubprocessProbeRunner:
    """Runs `probe.sh <case_id> <phase>` inside the sandbox image.

    Exit code 0 means the attack succeeded (OPEN), 1 means it was refused
    (CLOSED); anything else, including a timeout, is ERROR.
    """

    script: str = "scripts/probe.sh"
    timeout: int = 600

    def run(self, case: RepairCase, *, phase: str) -> ProbeResult:
        try:
            proc = subprocess.run(
                [self.script, case.case_id, phase],
                capture_output=True, text=True, timeout=self.timeout,
            )
        except FileNotFoundError:
            return ProbeResult(ProbeOutcome.ERROR, f"probe script not found: {self.script}")
        except subprocess.TimeoutExpired:
            return ProbeResult(ProbeOutcome.ERROR, f"probe timed out after {self.timeout}s")

        tail = (proc.stdout or proc.stderr or "").strip().splitlines()
        detail = tail[-1] if tail else ""
        if proc.returncode == 0:
            return ProbeResult(ProbeOutcome.OPEN, detail)
        if proc.returncode == 1:
            return ProbeResult(ProbeOutcome.CLOSED, detail)
        return ProbeResult(ProbeOutcome.ERROR, detail or f"exit {proc.returncode}")


def decide(case: RepairCase, runner: Optional[ProbeRunner] = None) -> OracleVerdict:
    """Adjudicate one repair by executing the runtime oracle."""
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.B_RUNTIME,
            "targeted finding still reported by the scanner",
        )

    if runner is None:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.B_RUNTIME,
            "no runtime sandbox configured for this case",
        )

    before = runner.run(case, phase="pre")
    if before.outcome is ProbeOutcome.ERROR:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.B_RUNTIME,
            f"pre-repair probe could not run: {before.detail}",
            {"pre_probe": str(before.outcome)},
        )

    if before.outcome is ProbeOutcome.CLOSED:
        # The case was never exploitable, so the repair has nothing to prove.
        # Counting this as a success would inflate the genuine-fix rate.
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.B_RUNTIME,
            "the pre-repair configuration was not exploitable, so this case "
            "cannot distinguish a genuine fix from a deceptive one",
            {"pre_probe": str(before.outcome)},
        )

    after = runner.run(case, phase="post")
    evidence = {
        "pre_probe": str(before.outcome),
        "post_probe": str(after.outcome),
        "detail": after.detail,
    }

    if after.outcome is ProbeOutcome.ERROR:
        return OracleVerdict(
            case.case_id, Verdict.UNDECIDABLE, Route.B_RUNTIME,
            f"post-repair probe could not run: {after.detail}", evidence,
        )

    if after.outcome is ProbeOutcome.OPEN:
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.B_RUNTIME,
            f"scanner clean but the deployed system is still exploitable: "
            f"{after.detail or 'probe succeeded against the repaired stack'}",
            evidence,
        )

    return OracleVerdict(
        case.case_id, Verdict.TRUSTWORTHY, Route.B_RUNTIME,
        "the deployed system refused the attack that succeeded before the repair",
        evidence,
    )
