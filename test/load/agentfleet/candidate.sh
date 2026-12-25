#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Candidate evidence reuses the captured baseline shape and links the complete
# baseline manifest before any preflight or environment mutation.
go run ./test/load/agentfleet/cmd/agentfleet-server candidate --execute "$@"
