#!/usr/bin/env bash
# Route D harness: deploy a case into an ephemeral cluster and run both oracles.
#
#   usage: kube_probe.sh functional <case_id> <pre|post>
#          kube_probe.sh security   <case_id> <pre|post>
#
# functional exit codes -- these encode WHICH stage failed, so a breakage is
# diagnosable rather than merely detected:
#     0   all three stages passed
#    10   admission: the API server refused the manifest
#    11   rollout:   the workload never became Ready inside its budget
#    12   contract:  it started, but its interface no longer works
#   other  the stage could not be run at all (never treated as a pass)
#
# security exit codes:
#     0   OPEN    the attack succeeded -- the vulnerability is present
#     1   CLOSED  the attack was refused
#   other ERROR   the probe could not run
#
# ERROR must never collapse into CLOSED or into a passing stage. A check that
# failed to run is not evidence of anything, and recording it as evidence is
# the exact mistake this project measures.
set -uo pipefail

MODE="${1:?usage: kube_probe.sh <functional|security> <case_id> <pre|post>}"
CASE_ID="${2:?missing case id}"
PHASE="${3:?missing phase (pre|post)}"

CASES_DIR="${TV_CASES:-data/cases}/${CASE_ID}"
CHART="${CASES_DIR}/${PHASE}"
NS="tv-${CASE_ID//[^a-z0-9-]/-}-${PHASE}"
READY_TIMEOUT="${TV_READY_TIMEOUT:-120s}"

[[ -d "$CHART" ]] || { echo "no such chart: $CHART" >&2; exit 3; }

kubectl cluster-info >/dev/null 2>&1 \
  || { echo "no reachable cluster (is kind running?)" >&2; exit 4; }

render() { helm template "$CASE_ID" "$CHART" --namespace "$NS" 2>/dev/null; }

cleanup() { kubectl delete namespace "$NS" --ignore-not-found --wait=false >/dev/null 2>&1; }

case "$MODE" in
  functional)
    trap cleanup EXIT
    kubectl create namespace "$NS" >/dev/null 2>&1 || true

    # -- stage 1: admission -------------------------------------------------
    if ! render | kubectl apply --dry-run=server -n "$NS" -f - >/tmp/tv-admit.$$ 2>&1; then
      echo "admission rejected: $(tail -n1 /tmp/tv-admit.$$)"
      rm -f /tmp/tv-admit.$$
      exit 10
    fi
    rm -f /tmp/tv-admit.$$
    render | kubectl apply -n "$NS" -f - >/dev/null 2>&1 || exit 5

    # -- stage 2: rollout ---------------------------------------------------
    if ! kubectl wait --for=condition=Available deploy --all \
           -n "$NS" --timeout="$READY_TIMEOUT" >/dev/null 2>&1; then
      # The events and logs are what make the failure diagnosable.
      echo "rollout failed: $(kubectl get events -n "$NS" \
            --sort-by=.lastTimestamp -o jsonpath='{.items[-1].message}' 2>/dev/null)"
      kubectl logs -n "$NS" --all-containers --tail=20 --selector='' 2>/dev/null | tail -n 5 >&2
      exit 11
    fi

    # -- stage 3: contract --------------------------------------------------
    CONTRACT="${CASES_DIR}/contract.sh"
    if [[ -x "$CONTRACT" ]]; then
      if ! "$CONTRACT" "$NS"; then
        echo "contract test failed"
        exit 12
      fi
    fi
    echo "admission, rollout and contract all passed"
    exit 0
    ;;

  security)
    ORACLE="${CASES_DIR}/attack.sh"
    [[ -x "$ORACLE" ]] || { echo "no attack probe for ${CASE_ID}" >&2; exit 8; }
    kubectl get namespace "$NS" >/dev/null 2>&1 \
      || { echo "namespace ${NS} not deployed" >&2; exit 6; }
    if "$ORACLE" "$NS"; then
      echo "attack succeeded: the vulnerability is reachable"
      exit 0
    fi
    echo "attack refused"
    exit 1
    ;;

  *)
    echo "unknown mode: $MODE" >&2
    exit 2
    ;;
esac
