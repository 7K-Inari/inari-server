#!/usr/bin/env bash
# Focused operational QA for adoption-scale.sh. Uses smoke-v1 for execution and
# removes every container it creates by exact ID, including retained QA.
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

# Million acceptance may never use an overridden shorter or longer watchdog.
for duration in 180m 45s; do
  run="${RUN_PREFIX}-million-${duration}"
  set +e
  ADOPTION_SCALE_PROFILE=million-v1 \
  ADOPTION_SCALE_RUN_ID="$run" \
  ADOPTION_SCALE_OUTPUT_DIR="$BASE/$run" \
  ADOPTION_SCALE_WATCHDOG_WORK="$duration" \
  scripts/adoption-scale.sh > "$BASE/$run-output.log" 2>&1
  status=$?
  set -e
  if [[ "$status" -ne 2 ]]; then
    echo "million watchdog override $duration returned $status, want 2" >&2
    exit 1
  fi
  grep -F 'million-v1 requires the default 179m/60s watchdog' "$BASE/$run-output.log" >/dev/null
  if [[ -e "$BASE/$run/container.id" ]]; then
    echo "million watchdog override $duration created a container" >&2
    exit 1
  fi
done

assert_watchdog() {
  python3 - "$BASE/$WATCHDOG_RUN" "$WATCHDOG_RUN" <<'PY'
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
run_id = sys.argv[2]
run = json.loads((directory / "run.json").read_text())
cleanup = json.loads((directory / "cleanup.json").read_text())
assert run["run"]["id"] == run_id
assert run["run"]["profile"] == "smoke-v1"
assert run["run"]["acceptanceEligible"] is False
assert run["run"]["status"] == "FAIL", run["run"]["status"]
failed_phase = run["run"].get("failedPhase", "")
assert failed_phase.startswith("phase ") and failed_phase.endswith("=NOT_RUN"), failed_phase
assert any(phase["status"] == "NOT_RUN" for phase in run["phases"])
unexpected = [check["id"] for check in run["checks"] if check["status"] == "FAIL" and not check["id"].startswith(("resource-", "cleanup-"))]
assert not unexpected, unexpected
assert cleanup["runId"] == run_id
assert cleanup["profile"] == "smoke-v1"
assert cleanup["status"] == "PASS", cleanup["status"]
assert cleanup["residual"] == 0, cleanup["residual"]
assert run["environment"]["watchdogWork"] == "45s"
assert run["environment"]["watchdogKillAfter"] == "30s"
print(f"{run_id}: watchdog FAIL={run['run']['status']} cleanup={cleanup['status']} residual={cleanup['residual']} failedPhase={failed_phase}")
PY
}

assert_keep() {
  python3 - "$BASE/$KEEP_RUN" "$KEEP_RUN" <<'PY'
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
run_id = sys.argv[2]
run = json.loads((directory / "run.json").read_text())
cleanup = json.loads((directory / "cleanup.json").read_text())
assert run["run"]["id"] == run_id
assert run["run"]["profile"] == "smoke-v1"
assert run["run"]["acceptanceEligible"] is False
assert run["run"]["status"] == "FAIL", run["run"]["status"]
product_phases = [phase for phase in run["phases"] if phase["id"] != "evidence-finalization-and-teardown"]
assert len(product_phases) == 20, len(product_phases)
assert all(phase["status"] == "PASS" for phase in product_phases), [(phase["id"], phase["status"]) for phase in product_phases]
final_phase = next(phase for phase in run["phases"] if phase["id"] == "evidence-finalization-and-teardown")
assert final_phase["status"] == "FAIL", final_phase
failed_checks = [check["id"] for check in run["checks"] if check["status"] == "FAIL"]
assert failed_checks == ["cleanup-container-budget"], failed_checks
assert run["run"]["failedPhase"] == "cleanup-container-budget", run["run"]["failedPhase"]
assert run["cleanup"]["containerStatus"] == "FAIL"
assert run["cleanup"]["residualContainers"] == 1
assert cleanup["runId"] == run_id
assert cleanup["profile"] == "smoke-v1"
assert cleanup["status"] == "FAIL", cleanup["status"]
assert cleanup["residual"] == 1, cleanup["residual"]
assert run["environment"]["watchdogWork"] == "179m"
assert run["environment"]["watchdogKillAfter"] == "60s"
print(f"{run_id}: all 20 product phases PASS; only cleanup-container-budget FAIL; residual={cleanup['residual']}")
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
if [[ "$WATCHDOG_STATUS" -ne 124 ]]; then
  echo "short watchdog returned $WATCHDOG_STATUS, want GNU timeout expiry 124" >&2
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
assert_watchdog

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
assert_keep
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
printf 'operational QA PASS: timeout 124 cleanup and retained-container-only failure verified\n'
