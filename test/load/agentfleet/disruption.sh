#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Only the fixed event-recovery composition is admitted. Arbitrary fault flags
# and rate/threshold overrides are deliberately not accepted.
go run ./test/load/agentfleet/cmd/agentfleet-server disruption --execute "$@"
