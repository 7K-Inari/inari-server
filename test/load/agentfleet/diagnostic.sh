#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Diagnostic profiles are fixed by the reviewed Go runner; arbitrary scale or
# threshold overrides are not accepted.
go run ./test/load/agentfleet/cmd/agentfleet-server diagnostic --execute "$@"
