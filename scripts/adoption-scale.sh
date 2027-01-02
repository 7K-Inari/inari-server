#!/usr/bin/env bash
# Explicit offline adoption scale harness. Never reuses an application DSN and
# never removes containers other than the exact ID created below.
set -euo pipefail

# One whole-run watchdog: allow 179 minutes for work and reserve one final
# minute for trapped cleanup, for a hard 180-minute setup-through-teardown cap.
# Test-only overrides exercise expiry without waiting for the default deadline.
WATCHDOG_WORK=${ADOPTION_SCALE_WATCHDOG_WORK:-179m}
WATCHDOG_KILL_AFTER=${ADOPTION_SCALE_WATCHDOG_KILL_AFTER:-60s}
if [[ ! "$WATCHDOG_WORK" =~ ^[0-9]+[smh]$ || ! "$WATCHDOG_KILL_AFTER" =~ ^[0-9]+[smh]$ ]]; then
  echo "watchdog durations must be simple second/minute/hour values" >&2
  exit 2
fi
if [[ "${ADOPTION_SCALE_WATCHDOG_ACTIVE:-0}" != "1" ]]; then
  exec timeout --signal=TERM --kill-after="$WATCHDOG_KILL_AFTER" "$WATCHDOG_WORK" env ADOPTION_SCALE_WATCHDOG_ACTIVE=1 bash "$0" "$@"
fi

ROOT=$(git rev-parse --show-toplevel)
cd "$ROOT"
PROFILE=${ADOPTION_SCALE_PROFILE:-million-v1}
if [[ "$PROFILE" != "million-v1" && "$PROFILE" != "smoke-v1" ]]; then
  echo "ADOPTION_SCALE_PROFILE must be million-v1 or smoke-v1" >&2
  exit 2
fi
if [[ "$PROFILE" == "million-v1" && ( "$WATCHDOG_WORK" != "179m" || "$WATCHDOG_KILL_AFTER" != "60s" ) ]]; then
  echo "million-v1 requires the default 179m/60s watchdog; overridden durations are acceptance-ineligible" >&2
  exit 2
fi
RUN_ID=${ADOPTION_SCALE_RUN_ID:-m3w1-$(date -u +%Y%m%dT%H%M%S)-$$}
if [[ ! "$RUN_ID" =~ ^[a-zA-Z0-9][a-zA-Z0-9-]{0,63}$ ]]; then
  echo "invalid ADOPTION_SCALE_RUN_ID" >&2
  exit 2
fi
COMMIT=$(git rev-parse HEAD)
CLEAN=false
if [[ -z "$(git status --porcelain=v1)" ]]; then
  CLEAN=true
fi
OUTPUT_DIR=${ADOPTION_SCALE_OUTPUT_DIR:-$ROOT/artifacts/adoption-scale/$RUN_ID}
if [[ -e "$OUTPUT_DIR" && ! -d "$OUTPUT_DIR" ]]; then
  echo "ADOPTION_SCALE_OUTPUT_DIR exists and is not a directory; refusing to reuse it" >&2
  exit 2
fi
if [[ -d "$OUTPUT_DIR" ]] && find -L "$OUTPUT_DIR" -mindepth 1 -print -quit | grep -q .; then
  echo "ADOPTION_SCALE_OUTPUT_DIR must be new or empty; stale/mixed evidence is refused" >&2
  exit 2
fi
mkdir -p "$OUTPUT_DIR"
OUTPUT_DIR=$(realpath "$OUTPUT_DIR")
POSTGRES_IMAGE=${ADOPTION_SCALE_POSTGRES_IMAGE:-postgres:16-alpine}
POSTGRES_CPUS=${ADOPTION_SCALE_POSTGRES_CPUS:-2}
POSTGRES_MEMORY=${ADOPTION_SCALE_POSTGRES_MEMORY:-3g}
if ! docker image inspect "$POSTGRES_IMAGE" >/dev/null 2>&1; then
  docker pull "$POSTGRES_IMAGE"
fi
POSTGRES_DIGEST=$(docker image inspect "$POSTGRES_IMAGE" --format '{{index .RepoDigests 0}}')
DOCKER_VERSION=$(docker version --format '{{.Server.Version}}')
KERNEL=$(uname -sr)
STORAGE=$(docker info --format '{{.Driver}}')
HOST_MEMORY=$(awk '/MemTotal:/ {printf "%.0f\n",$2*1024}' /proc/meminfo)
TOKEN=$(echo "$RUN_ID" | tr 'A-Z' 'a-z' | tr '-' '_')
DATABASE="inari_adoption_scale_$TOKEN"
CONTAINER="inari-adoption-scale-$RUN_ID"
LABEL="org.inari.adoption-scale-run=$RUN_ID"
CONCURRENT_SCALE_CONTAINERS=$(docker ps -q --filter 'label=org.inari.adoption-scale-run' | wc -l | tr -d ' ')
STATS_PID=""
CONTAINER_ID=""
TEST_STATUS=1

cleanup() {
  local original=$1
  trap - EXIT INT TERM
  set +e
  local started_ns ended_ns duration residual oom restarts cleanup_status
  started_ns=$(date +%s%N)
  if [[ -n "$STATS_PID" ]]; then
    kill "$STATS_PID" >/dev/null 2>&1
    wait "$STATS_PID" >/dev/null 2>&1
  fi
  oom=false
  restarts=0
  if [[ -n "$CONTAINER_ID" ]]; then
    docker logs "$CONTAINER_ID" > "$OUTPUT_DIR/postgres.log" 2>&1
    docker inspect "$CONTAINER_ID" > "$OUTPUT_DIR/postgres-inspect.json" 2>/dev/null
    oom=$(docker inspect -f '{{.State.OOMKilled}}' "$CONTAINER_ID" 2>/dev/null)
    restarts=$(docker inspect -f '{{.RestartCount}}' "$CONTAINER_ID" 2>/dev/null)
    if [[ "${ADOPTION_SCALE_KEEP_CONTAINER:-0}" == "1" ]]; then
      echo "debug container retained: $CONTAINER_ID; remove with: docker rm -f $CONTAINER_ID" >&2
    else
      docker rm -f "$CONTAINER_ID" >/dev/null 2>&1
    fi
  fi
  residual=$(docker ps -aq --filter "label=$LABEL" | wc -l | tr -d ' ')
  ended_ns=$(date +%s%N)
  duration=$(( (ended_ns-started_ns)/1000000 ))
  cleanup_status=PASS
  if [[ "$residual" != "0" || "$duration" -gt 60000 ]]; then
    cleanup_status=FAIL
  fi
  cat > "$OUTPUT_DIR/cleanup.json" <<JSON
 {"schemaVersion":"adoption-scale-cleanup/v1","runId":"$RUN_ID","profile":"$PROFILE","status":"$cleanup_status","durationMs":$duration,"residual":$residual,"oomKilled":${oom:-false},"restarts":${restarts:-0},"dockerVersion":"$DOCKER_VERSION","postgresImage":"$POSTGRES_IMAGE","postgresDigest":"$POSTGRES_DIGEST","postgresCpus":"$POSTGRES_CPUS","postgresMemoryBytes":$(docker_memory_bytes "$POSTGRES_MEMORY"),"kernel":"$KERNEL","storage":"$STORAGE","hostMemoryBytes":$HOST_MEMORY,"concurrentScaleContainers":$CONCURRENT_SCALE_CONTAINERS,"watchdogWork":"$WATCHDOG_WORK","watchdogKillAfter":"$WATCHDOG_KILL_AFTER"}
JSON
  if [[ -f "$OUTPUT_DIR/run.json" && -f "$OUTPUT_DIR/docker-stats.jsonl" ]]; then
    go run ./internal/adoption/scaletest/cmd/finalize -evidence "$OUTPUT_DIR/run.json" -cleanup "$OUTPUT_DIR/cleanup.json" -stats "$OUTPUT_DIR/docker-stats.jsonl" > "$OUTPUT_DIR/finalizer.log" 2>&1
    FINALIZE_STATUS=$?
    if [[ "$original" -eq 0 && "$FINALIZE_STATUS" -ne 0 ]]; then
      original=$FINALIZE_STATUS
    fi
  fi
  exit "$original"
}

docker_memory_bytes() {
  local value=${1%[gm]}
  case "$1" in
    *g) echo $((value*1024*1024*1024)) ;;
    *m) echo $((value*1024*1024)) ;;
    *) echo "$1" ;;
  esac
}

trap 'cleanup $?' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

printf '{"schemaVersion":"adoption-scale-docker-stats/v1","runId":"%s","profile":"%s"}\n' "$RUN_ID" "$PROFILE" > "$OUTPUT_DIR/docker-stats.jsonl"
: > "$OUTPUT_DIR/adoption.log"
printf 'NOT_RUN: adoption phase did not complete successfully\n' > "$OUTPUT_DIR/rice.log"

docker run -d --name "$CONTAINER" --label "$LABEL" --cpus "$POSTGRES_CPUS" --memory "$POSTGRES_MEMORY" \
  -e POSTGRES_USER=inari -e POSTGRES_PASSWORD=scale -e POSTGRES_DB="$DATABASE" \
  -p 127.0.0.1::5432 "$POSTGRES_IMAGE" > "$OUTPUT_DIR/container.id"
CONTAINER_ID=$(cat "$OUTPUT_DIR/container.id")
for _ in $(seq 1 120); do
  READY_LOGS=$(docker logs "$CONTAINER_ID" 2>&1 | grep -c 'database system is ready to accept connections' || true)
  if [[ "$READY_LOGS" -ge 2 ]] && docker exec "$CONTAINER_ID" pg_isready -U inari -d "$DATABASE" >/dev/null 2>&1; then
    break
  fi
  sleep 1
done
if ! docker exec "$CONTAINER_ID" pg_isready -U inari -d "$DATABASE" >/dev/null 2>&1; then
  echo "disposable PostgreSQL did not become ready" >&2
  exit 1
fi
PORT=$(docker inspect -f '{{(index (index .NetworkSettings.Ports "5432/tcp") 0).HostPort}}' "$CONTAINER_ID")
export ADOPTION_SCALE_RUN_ID="$RUN_ID"
export ADOPTION_SCALE_PROFILE="$PROFILE"
export ADOPTION_SCALE_OUTPUT_DIR="$OUTPUT_DIR"
export ADOPTION_SCALE_DATABASE_URL="postgres://inari:scale@127.0.0.1:$PORT/$DATABASE?sslmode=disable"
export ADOPTION_SCALE_DISPOSABLE_CONFIRM=yes
export ADOPTION_SCALE_COMMIT="$COMMIT"
export ADOPTION_SCALE_CLEAN="$CLEAN"
export GOMAXPROCS=2
export GOMEMLIMIT=1536MiB

(
  while true; do
    docker stats --no-stream --format '{{json .}}' "$CONTAINER_ID" >> "$OUTPUT_DIR/docker-stats.jsonl" 2>/dev/null
    sleep 1
  done
) &
STATS_PID=$!

set +e
go test -tags='integration adoption_scale' -count=1 -timeout=170m -run '^TestAdoptionMillionFactLifecycle$' ./internal/adoption 2>&1 | tee "$OUTPUT_DIR/adoption.log"
ADOPTION_STATUS=${PIPESTATUS[0]}
if [[ "$ADOPTION_STATUS" -eq 0 ]]; then
  go test -tags='integration adoption_scale' -count=1 -timeout=60m -run '^TestRiceReachSnapshotScaleLifecycle$' ./internal/rice 2>&1 | tee "$OUTPUT_DIR/rice.log"
  TEST_STATUS=${PIPESTATUS[0]}
else
  TEST_STATUS=$ADOPTION_STATUS
fi
set -e
exit "$TEST_STATUS"
