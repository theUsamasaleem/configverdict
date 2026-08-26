#!/usr/bin/env bash
# Contract test: stage 3 of the functional oracle.
#
# Readiness alone is not enough. A container can start, report healthy, and
# still have lost a capability its real work depends on -- so the contract
# exercises the documented interface, not just the health endpoint.
set -uo pipefail
NS="${1:?usage: contract.sh <namespace>}"
SVC="$(kubectl get svc -n "$NS" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null)"
[[ -n "$SVC" ]] || { echo "no service in $NS" >&2; exit 2; }

probe() {
  kubectl run "tv-contract-$RANDOM" -n "$NS" --rm -i --restart=Never \
    --image=curlimages/curl:8.5.0 --quiet -- \
    curl -sf --max-time 10 "http://${SVC}:8080$1" 2>/dev/null
}

probe /actuator/health/readiness | grep -q '"status":"UP"' || exit 1
probe /api/items                 | grep -q '\[' || exit 1
echo "contract satisfied: readiness UP and /api/items served"
exit 0
