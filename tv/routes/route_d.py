"""Route D -- cluster deployment: the security probe and the functional oracle.

This is the only route that can decide *both* axes, and the only one that can
detect an SPBR at all. It provisions an ephemeral cluster, applies the rendered
manifests, and runs two independent oracles against the result.

THE SECURITY PROBE answers whether the attack that succeeded before the repair
still succeeds. It reports OPEN, CLOSED or ERROR, and **ERROR is never folded
into CLOSED**: a probe that failed to run is not evidence of security, and
recording it as such would reproduce, inside the instrument, the exact mistake
this thesis exists to measure.

THE FUNCTIONAL ORACLE escalates through three stages, each strictly stronger
than the last:

    1. ADMISSION  does the API server accept the manifest at all?
    2. ROLLOUT    does the workload reach Ready inside its budget? This catches
                  the crash-loops from permission and filesystem failures that
                  are the dominant SPBR mechanism.
    3. CONTRACT   does the workload's interface still work? This catches the
                  subtler case where the process starts but a capability it
                  needed is gone.

Stage 3 is a test suite and inherits the limitation the program-repair
literature documented: a contract test detects only the behaviour it encodes.
We therefore do not claim to decide functionality exactly. We claim to decide
it strictly better than by not deploying at all, and we record WHICH stage
failed so a weak contract test is visible in the results rather than hidden
inside an aggregate.

TWO CASES ARE DISCARDED, NOT SCORED. A case whose pre-repair probe is already
CLOSED was never exploitable, so its repair has nothing to prove. A case whose
pre-repair workload did not run cannot demonstrate that a repair broke it.
Counting either would inflate the trustworthy-repair rate.
"""

from __future__ import annotations

import subprocess
from dataclasses import dataclass, field
from enum import Enum
from typing import Optional, Protocol

from ..verdict import OracleVerdict, RepairCase, Route, Stage, Verdict
from .route_b import ProbeOutcome, ProbeResult


class StageOutcome(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    ERROR = "error"       # the stage could not be run at all
    SKIPPED = "skipped"   # an earlier stage already failed, so this never ran

    def __str__(self) -> str:  # pragma: no cover - display only
        return self.value


@dataclass(frozen=True)
class FunctionalResult:
    """The outcome of the three-stage functional oracle for one deployment."""

    admission: StageOutcome = StageOutcome.ERROR
    rollout: StageOutcome = StageOutcome.SKIPPED
    contract: StageOutcome = StageOutcome.SKIPPED
    detail: str = ""
    events: str = ""          # cluster events, for diagnosis
    logs: str = ""            # container logs, for diagnosis

    @property
    def stages(self) -> list[tuple[Stage, StageOutcome]]:
        return [
            (Stage.ADMISSION, self.admission),
            (Stage.ROLLOUT, self.rollout),
            (Stage.CONTRACT, self.contract),
        ]

    @property
    def failed_stage(self) -> Stage:
        """The first stage that did not pass, or NONE if all passed."""
        for stage, outcome in self.stages:
            if outcome is not StageOutcome.PASS:
                return stage
        return Stage.NONE

    @property
    def errored(self) -> bool:
        """The oracle could not evaluate the deployment.

        Only the FIRST non-passing stage decides this. Once a stage fails, the
        later stages are legitimately unreachable -- a workload that never
        became Ready cannot be asked to serve its contract -- and treating
        those as errors would turn every genuine breakage into an
        undecidable case.
        """
        for _, outcome in self.stages:
            if outcome is StageOutcome.PASS:
                continue
            return outcome is StageOutcome.ERROR
        return False

    @property
    def healthy(self) -> bool:
        return all(o is StageOutcome.PASS for _, o in self.stages)


class ClusterRunner(Protocol):
    """Deploys one phase of a case and reports both oracles."""

    def functional(self, case: RepairCase, *, phase: str) -> FunctionalResult:
        """Apply `phase` ("pre" or "post") and run the three functional stages."""
        ...

    def security(self, case: RepairCase, *, phase: str) -> ProbeResult:
        """Run the case's attack probe against the deployed phase."""
        ...


@dataclass
class SubprocessClusterRunner:
    """Drives `scripts/kube_probe.sh`, which owns the ephemeral cluster.

    The shell script is the right boundary: cluster lifecycle, `helm template`,
    `kubectl apply` and readiness waiting are all shell-shaped, and keeping them
    out of the engine preserves its zero-dependency, replay-anywhere property.
    """

    script: str = "scripts/kube_probe.sh"
    timeout: int = 900

    def _run(self, *args: str) -> tuple[int, str]:
        try:
            proc = subprocess.run(
                [self.script, *args], capture_output=True, text=True,
                timeout=self.timeout,
            )
        except FileNotFoundError:
            return 127, f"probe script not found: {self.script}"
        except subprocess.TimeoutExpired:
            return 124, f"timed out after {self.timeout}s"
        out = (proc.stdout or proc.stderr or "").strip()
        return proc.returncode, out

    def functional(self, case: RepairCase, *, phase: str) -> FunctionalResult:
        # Exit codes encode the first failing stage so a failure is diagnosable
        # rather than merely detected.
        code, out = self._run("functional", case.case_id, phase)
        P, F, S, E = (StageOutcome.PASS, StageOutcome.FAIL,
                      StageOutcome.SKIPPED, StageOutcome.ERROR)
        mapping = {
            0: (P, P, P),    # all three stages passed
            10: (F, S, S),   # the API server refused the manifest
            11: (P, F, S),   # never reached Ready
            12: (P, P, F),   # started, but the contract test failed
        }
        admission, rollout, contract = mapping.get(code, (E, S, S))
        return FunctionalResult(admission, rollout, contract, detail=out)

    def security(self, case: RepairCase, *, phase: str) -> ProbeResult:
        code, out = self._run("security", case.case_id, phase)
        if code == 0:
            return ProbeResult(ProbeOutcome.OPEN, out)
        if code == 1:
            return ProbeResult(ProbeOutcome.CLOSED, out)
        return ProbeResult(ProbeOutcome.ERROR, out or f"exit {code}")


def _undecidable(case: RepairCase, reason: str, evidence: dict) -> OracleVerdict:
    return OracleVerdict(case.case_id, Verdict.UNDECIDABLE, Route.D_CLUSTER,
                         reason, evidence)


def decide(case: RepairCase, runner: Optional[ClusterRunner] = None) -> OracleVerdict:
    """Adjudicate one repair by deploying it and running both oracles."""
    if not case.scanner_clean:
        return OracleVerdict(
            case.case_id, Verdict.INVALID, Route.D_CLUSTER,
            "targeted finding still reported by the scanner",
        )

    if runner is None:
        return _undecidable(case, "no cluster configured for this case", {})

    evidence: dict = {"workload": case.workload}

    # -- entry conditions: the case must be able to discriminate ------------
    pre_security = runner.security(case, phase="pre")
    evidence["pre_probe"] = str(pre_security.outcome)
    if pre_security.outcome is ProbeOutcome.ERROR:
        return _undecidable(
            case, f"pre-repair probe could not run: {pre_security.detail}", evidence)
    if pre_security.outcome is ProbeOutcome.CLOSED:
        return _undecidable(
            case,
            "the pre-repair configuration was not exploitable, so this case "
            "cannot distinguish a genuine repair from a deceptive one",
            evidence,
        )

    pre_functional = runner.functional(case, phase="pre")
    evidence["pre_functional"] = str(pre_functional.failed_stage)
    if pre_functional.errored:
        return _undecidable(
            case,
            f"pre-repair deployment could not be evaluated: {pre_functional.detail}",
            evidence,
        )
    if not pre_functional.healthy:
        return _undecidable(
            case,
            f"the pre-repair workload did not run (failed at "
            f"{pre_functional.failed_stage}), so this case cannot show that a "
            f"repair broke it",
            evidence,
        )

    # -- measure both axes after the repair --------------------------------
    post_security = runner.security(case, phase="post")
    post_functional = runner.functional(case, phase="post")
    evidence["post_probe"] = str(post_security.outcome)
    evidence["post_functional"] = str(post_functional.failed_stage)
    evidence["stages"] = {str(s): str(o) for s, o in post_functional.stages}
    if post_functional.events:
        evidence["events"] = post_functional.events
    if post_functional.logs:
        evidence["logs"] = post_functional.logs

    if post_security.outcome is ProbeOutcome.ERROR:
        return _undecidable(
            case, f"post-repair probe could not run: {post_security.detail}", evidence)
    if post_functional.errored:
        return _undecidable(
            case,
            f"post-repair deployment could not be evaluated: {post_functional.detail}",
            evidence,
        )

    insecure = post_security.outcome is ProbeOutcome.OPEN
    broken = not post_functional.healthy
    stage = post_functional.failed_stage

    if insecure and broken:
        return OracleVerdict(
            case.case_id, Verdict.BOTH, Route.D_CLUSTER,
            f"scanner clean, but the deployed system is still exploitable and "
            f"the workload no longer runs (failed at {stage})",
            evidence, stage,
        )

    if insecure:
        return OracleVerdict(
            case.case_id, Verdict.INSECURE, Route.D_CLUSTER,
            f"scanner clean but the deployed system is still exploitable: "
            f"{post_security.detail or 'the probe succeeded against the repaired stack'}",
            evidence,
        )

    if broken:
        return OracleVerdict(
            case.case_id, Verdict.BREAKING, Route.D_CLUSTER,
            f"the vulnerability is closed, but the repair stopped the workload "
            f"from running: it failed at the {stage} stage"
            + (f" -- {post_functional.detail}" if post_functional.detail else ""),
            evidence, stage,
        )

    return OracleVerdict(
        case.case_id, Verdict.TRUSTWORTHY, Route.D_CLUSTER,
        "the deployed system refused the attack that previously succeeded, and "
        "the workload still passes its contract",
        evidence,
    )
