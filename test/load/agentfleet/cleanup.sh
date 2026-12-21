#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
export AGENTFLEET_SHAPE_PATH="${AGENTFLEET_SHAPE_PATH:-${AGENTFLEET_ARTIFACT_ROOT:-/tmp/agentfleet-evidence}/raw/shape.json}"
go run ./test/load/agentfleet/cmd/agentfleet-server cleanup --execute "$@"
