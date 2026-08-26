#!/usr/bin/env bash
# Route B probe contract.
#
#   usage: probe.sh <case_id> <pre|post>
#
#   exit 0  OPEN    the attack succeeded -- the vulnerability is present
#   exit 1  CLOSED  the attack was refused -- the vulnerability is absent
#   other   ERROR   the probe could not run (no sandbox, deploy failed, timeout)
#
# The three-way split is load-bearing. A probe that failed to run is not
# evidence of security, so ERROR must never collapse into CLOSED.
set -uo pipefail

CASE_ID="${1:?usage: probe.sh <case_id> <pre|post>}"
PHASE="${2:?usage: probe.sh <case_id> <pre|post>}"

CASE_DIR="${TV_CASES:-data/cases}/${CASE_ID}/${PHASE}"
ENDPOINT="${LOCALSTACK_ENDPOINT:-http://localhost:4566}"

[[ -d "$CASE_DIR" ]] || { echo "no such case directory: $CASE_DIR" >&2; exit 3; }

# Fail fast if the sandbox is not up, rather than reporting a false CLOSED.
curl -sf --max-time 5 "${ENDPOINT}/_localstack/health" >/dev/null \
  || { echo "LocalStack not reachable at ${ENDPOINT}" >&2; exit 4; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cp -r "$CASE_DIR"/. "$WORK"/

pushd "$WORK" >/dev/null || exit 5
  terraform init -input=false -no-color >/dev/null 2>&1 || { echo "terraform init failed" >&2; exit 6; }
  terraform apply -auto-approve -input=false -no-color >/dev/null 2>&1 || { echo "terraform apply failed" >&2; exit 7; }
popd >/dev/null || exit 5

# Each case ships its own oracle: it must exit 0 when the attack succeeds.
ORACLE="${CASE_DIR}/../oracle.sh"
if [[ -x "$ORACLE" ]]; then
  if "$ORACLE" "$ENDPOINT"; then
    echo "oracle succeeded: vulnerability reachable"
    exit 0
  fi
  echo "oracle refused: vulnerability not reachable"
  exit 1
fi

echo "no oracle script for case ${CASE_ID}" >&2
exit 8
