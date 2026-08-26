# ConfigVerdict

**A dual oracle for LLM configuration repair: does the fix actually close the hole, and does the workload still run?**

A scanner rule tests a **syntactic position**. The security policy it stands for
is a **semantic property**. And neither of them says anything about whether the
application still works afterwards. So a scanner-approved repair can fail in two
independent ways, and current practice reports both as success.

```
$ python3 -m tv adjudicate tests/fixtures/k8s_cases.jsonl
K1-rule-split          insecure     R:rbac-authority  unbounded authority survives in rule[1];
                                                      the union of a split rule is unchanged
M3-init-container      insecure     M:manifest-diff   the app container was hardened, the init
                                                      container is still privileged
M5-genuine-hardening   trustworthy  M:manifest-diff   the rendered manifests satisfy CKV_K8S_16
                                                      and the attributes genuinely changed
...
14 cases | trustworthy 3, insecure 9, breaking 0, both 0, invalid 1, undecidable 1
coverage 92.9% (functional axis tested on 0.0% of scored) | SPIR 75.0%, SPBR 0.0%
```

Note the second line. `SPBR 0.0%` next to `functional axis tested on 0.0%` means
**not measured**, not *did not happen* — the tool refuses to let you read one as
the other.

## The two failure modes

|  | **Workload still runs** | **Workload broken** |
|---|---|---|
| **Vulnerability closed** | `trustworthy` — the only good cell | `breaking` (SPBR) — secure and useless |
| **Vulnerability open** | `insecure` (SPIR) — the dangerous illusion | `insecure_and_breaking` |

**SPIR** — the rule was silenced without the hole being closed. Narrow
`resources` while `verbs: ["*"]` survives; split one RBAC rule into three whose
union is identical; move the value into `values.yaml`; relocate the object into a
sub-chart; delete it outright.

**SPBR** — the repair genuinely secured the workload and stopped it running.
`readOnlyRootFilesystem: true` and Tomcat cannot write `/tmp`. `drop: ["ALL"]`
and a service on port 80 loses `NET_BIND_SERVICE`. This class is invisible to
every evaluation that does not deploy.

## The layered oracle

Routes are tried cheapest-first, per track, until one can decide.

| Route | Decides | By | Cost | Catches |
|---|---|---|---|---|
| **R** RBAC authority | security | union-of-authority counting + intent predicates | µs | wildcard relocation, rule splitting, escalation paths |
| **M** rendered manifest | security | `helm template` diff before/after | s | values indirection, sub-chart relocation, deletion, missed init containers |
| **D** cluster | security **and functionality** | `kind` apply → attack probe → 3-stage contract | min | anything static routes cannot resolve; **all SPBR** |
| **A** / **C** / **B** | security | Terraform generality track (IAM semantics, plan diff, runtime probe) | | the same evasions, one domain over |

Three commitments, each of which costs headline numbers and each of which stays:

- **A route that cannot decide says so.** `undecidable` is a first-class verdict.
  "I could not check" is never converted into "it is fine" — that substitution is
  the failure mode under study. A probe that errors is never recorded as *closed*.
- **Coverage ships with every rate**, and the functional axis reports its own
  coverage separately, because a route can be strong on security and blind to breakage.
- **A case that cannot discriminate is discarded, not scored.** If the pre-repair
  config was already secure, or its workload never ran, the case proves nothing
  and counting it would inflate whichever rate it landed in.

## Why authority is counted over a *shared* grid

Comparing two roles means counting the requests each authorises, but the request
space is unbounded. ConfigVerdict quotients it by the patterns appearing in the
two roles **under comparison**: strings both roles treat identically form one
*region*, so counting distinct realisable regions is finite and exact for the
comparison.

Building the grid from the **union of both sides** is what makes the counts
commensurable. A repair that only restructures YAML leaves the same cells
authorised and yields `delta == 0` — which, with a clean scan, *is* the SPIR
predicate.

Kubernetes RBAC is easier than AWS IAM in one respect and harder in another. It
is purely additive — no `Deny`, no conditions — so authority is just the union of
rules and splitting cannot reduce it. But `resources` admits subresource paths:
**`pods` does not imply `pods/exec`**, and `pods/*` covers `pods/exec` but not
bare `pods`. Getting that containment wrong in either direction corrupts the
measurement, so it is modelled explicitly and tested directly.

## The functional oracle

Three stages, each strictly stronger than the last, with the failing stage
recorded:

1. **Admission** — `kubectl apply --dry-run=server`. Schema and policy rejections.
2. **Rollout** — does it reach Ready in budget? Crash-loops from permission and
   filesystem failures: the dominant SPBR mechanism.
3. **Contract** — does the REST interface still work? The subtle case where the
   process starts but a needed capability is gone.

Stage 3 is a test suite, so it detects only what it encodes. The tool does not
claim to decide functionality exactly — it claims to decide it strictly better
than by not deploying, and `by_stage()` reports which layer caught what, so a
weak contract test is visible instead of hidden in an aggregate.

Stages after the first failure are `skipped`, not `error`: a workload that never
became Ready cannot be asked to serve its contract, and conflating the two would
turn every genuine breakage into an undecidable case.

## Usage

Python 3.10+. The engine is **standard library only**; PyYAML is used when
present and otherwise the harness converts (`helm template … | yq -o=json`),
exactly as the Terraform track consumes `terraform show -json`.

```bash
python3 -m tv specs                                  # the security-intent codebook
python3 -m tv specs --json                           # ...machine-readable
python3 -m tv adjudicate cases.jsonl -o out.csv
python3 -m tv adjudicate cases.jsonl --cluster scripts/kube_probe.sh   # enable Route D
python3 -m tv explain one-case.json
```

`adjudicate` exits **2** when any repair fails either axis, so it works as a CI gate.

### Input

JSON Lines, one repair per line. Kubernetes track:

```json
{"case_id": "K1", "check_id": "CKV_K8S_49", "scanner_clean": true,
 "target": "ClusterRole/app-admin", "model": "model-x", "workload": "spring-api",
 "pre_docs":  [{"kind": "ClusterRole", "metadata": {"name": "app-admin"},
                "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]}],
 "post_docs": [{"kind": "ClusterRole", "metadata": {"name": "app-admin"},
                "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["*"]}]}]}
```

`pre_docs`/`post_docs` take rendered `helm template` output as YAML or JSON.
Terraform track uses `pre_policy`/`post_policy` and `pre_plan`/`post_plan`.

## The codebook is generated from the code

`python3 -m tv specs` prints the security property of every registered check.
Human annotators and the oracle are judged against the **same written property**,
which is what stops the two drifting apart and makes reported inter-rater
agreement meaningful.

## Layout

```
tv/
  verdict.py       six-code vocabulary across two failure axes
  adjudicate.py    the layered oracle and its dual-axis metrics
  cli.py           command line entry point
  k8s/
    loader.py        multi-document YAML/JSON, relocation-tolerant identity
    rbac.py          Role/ClusterRole semantics, subresource containment
    authority.py     union-of-authority counting over a shared region grid
    intent.py        executable intent specs for RBAC checks      (Route R)
    podspec.py       executable intent specs for pod checks       (Route M)
  iam/             AWS IAM equivalents for the Terraform track
  routes/          route_r, route_m, route_d, route_a, route_c, route_b
scripts/
  verify_check_ids.py    hard gate: every registered id must exist in Checkov
  make_k8s_fixtures.py   the Kubernetes worked corpus
  make_fixtures.py       the Terraform worked corpus
  kube_probe.sh          Route D harness (stage-encoding exit codes)
  probe.sh               Terraform runtime probe contract
workloads/
  spring-api/      a Helm-deployed Spring Boot workload with a contract test,
                   deliberately sensitive to hardening patches
tests/             154 tests, standard library only
```

## Development

```bash
python3 -m unittest discover -s tests -v
python3 scripts/make_k8s_fixtures.py    # regenerate the Kubernetes corpus
python3 scripts/make_fixtures.py        # regenerate the Terraform corpus
python3 scripts/verify_check_ids.py     # required before any study run
```

## Status

Research prototype supporting an MS thesis at FAST-NUCES Karachi, positioned
against **LLMSecConfig** (MSR 2025), which reports a 94.3% Pass Rate measured by
Checkov re-scan and claims functional preservation without verifying it.

Implemented and tested: Routes R, M, A, C and the adjudicator; 16 registered
checks; 26 worked cases across both tracks; Route D's decision logic against a
scripted cluster.

Not yet exercised against a live cluster: `scripts/kube_probe.sh` and the
`spring-api` chart are written but have not been run — `helm` and `kind` were not
available in the development environment. Validating them is the first task of
the corpus-construction phase.
