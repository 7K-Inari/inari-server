#!/usr/bin/env bash
# Focused operational QA for adoption-scale.sh. Uses smoke-v1 only and removes
# every container it creates by exact ID, including retained-container QA.
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
RUN_PREFIX=${ADOPTION_SCALE_QA_RUN_ID:-qa-operations-$$}
BASE=${ADOPTION_SCALE_QA_OUTPUT_ROOT:-$ROOT/artifacts/adoption-scale}
WATCHDOG_RUN="${RUN_PREFIX}-expiry"
KEEP_RUN="${RUN_PREFIX}-keep"
mkdir -p "$BASE"

cleanup() {
  trap - EXIT INT TERM
  set +e
  for run in "$WATCHDOG_RUN" "$KEEP_RUN"; do
    if [[ -f "$BASE/$run/container.id" ]]; then
      id=$(cat "$BASE/$run/container.id")
      if docker inspect "$id" >/dev/null 2>&1; then
        docker rm -f "$id" >/dev/null 2>&1
      fi
    fi
  done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

assert_nonpassing() {
  local run=$1 expected_cleanup=$2 expected_residual=$3 expected_overall=$4
  python3 - "$BASE/$run" "$run" "$expected_cleanup" "$expected_residual" "$expected_overall" <<'PY'
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
run_id = sys.argv[2]
expected_cleanup = sys.argv[3]
expected_residual = int(sys.argv[4])
expected_overall = sys.argv[5]
run = json.loads((directory / "run.json").read_text())
cleanup = json.loads((directory / "cleanup.json").read_text())
assert run["run"]["id"] == run_id, (run["run"]["id"], run_id)
assert run["run"]["profile"] == "smoke-v1", run["run"]["profile"]
assert run["run"]["acceptanceEligible"] is False
assert run["run"]["status"] != "PASS", run["run"]["status"]
if expected_overall != "NONPASS":
    assert run["run"]["status"] == expected_overall, run["run"]["status"]
assert cleanup["runId"] == run_id, (cleanup["runId"], run_id)
assert cleanup["profile"] == "smoke-v1", cleanup["profile"]
assert cleanup["status"] == expected_cleanup, cleanup["status"]
assert cleanup["residual"] == expected_residual, cleanup["residual"]
print(f"{run_id}: run={run['run']['status']} cleanup={cleanup['status']} residual={cleanup['residual']}")
PY
}

set +e
ADOPTION_SCALE_PROFILE=smoke-v1 \
ADOPTION_SCALE_RUN_ID="$WATCHDOG_RUN" \
ADOPTION_SCALE_OUTPUT_DIR="$BASE/$WATCHDOG_RUN" \
ADOPTION_SCALE_WATCHDOG_WORK=45s \
ADOPTION_SCALE_WATCHDOG_KILL_AFTER=30s \
scripts/adoption-scale.sh > "$BASE/$WATCHDOG_RUN-output.log" 2>&1
WATCHDOG_STATUS=$?
set -e
if [[ "$WATCHDOG_STATUS" -eq 0 ]]; then
  echo "short watchdog run unexpectedly passed" >&2
  exit 1
fi
if [[ ! -f "$BASE/$WATCHDOG_RUN/run.json" ]]; then
  echo "short watchdog did not leave non-passing run.json evidence" >&2
  exit 1
fi
if [[ ! -f "$BASE/$WATCHDOG_RUN/container.id" ]]; then
  echo "short watchdog did not create its disposable container" >&2
  exit 1
fi
WATCHDOG_ID=$(cat "$BASE/$WATCHDOG_RUN/container.id")
if docker inspect "$WATCHDOG_ID" >/dev/null 2>&1; then
  echo "short watchdog left container $WATCHDOG_ID running" >&2
  exit 1
fi
assert_nonpassing "$WATCHDOG_RUN" PASS 0 NONPASS

set +e
ADOPTION_SCALE_PROFILE=smoke-v1 \
ADOPTION_SCALE_RUN_ID="$KEEP_RUN" \
ADOPTION_SCALE_OUTPUT_DIR="$BASE/$KEEP_RUN" \
ADOPTION_SCALE_KEEP_CONTAINER=1 \
scripts/adoption-scale.sh > "$BASE/$KEEP_RUN-output.log" 2>&1
KEEP_STATUS=$?
set -e
if [[ "$KEEP_STATUS" -eq 0 ]]; then
  echo "retained-container run unexpectedly passed" >&2
  exit 1
fi
if [[ ! -f "$BASE/$KEEP_RUN/container.id" ]]; then
  echo "retained-container run did not create its disposable container" >&2
  exit 1
fi
KEEP_ID=$(cat "$BASE/$KEEP_RUN/container.id")
if ! docker inspect "$KEEP_ID" >/dev/null 2>&1; then
  echo "retained-container QA container $KEEP_ID is unexpectedly absent" >&2
  exit 1
fi
assert_nonpassing "$KEEP_RUN" FAIL 1 FAIL
grep -F "debug container retained: $KEEP_ID; remove with: docker rm -f $KEEP_ID" "$BASE/$KEEP_RUN-output.log" >/dev/null
(
  cd "$BASE/$KEEP_RUN"
  sha256sum -c SHA256SUMS >/dev/null
)
docker rm -f "$KEEP_ID" >/dev/null
if docker inspect "$KEEP_ID" >/dev/null 2>&1; then
  echo "failed to remove retained QA container $KEEP_ID" >&2
  exit 1
fi
printf 'operational QA PASS: watchdog cleanup and retained-container FAIL verified\n'
