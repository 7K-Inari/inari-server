#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# An unset shape path selects the required real-registration canary. The
# orchestrator writes the captured shape for later cleanup/reuse.
go run ./test/load/agentfleet/cmd/agentfleet-server baseline --execute "$@"
