#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
go run ./test/load/agentfleet/cmd/agentfleet-server preflight "$@"
