#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."
# Read-only permissionMatrix evidence only. This never emits the DR five-check
# document or claims rebuild/replay/PITR/RPO/RTO/smoke/reconnect status.
go run ./test/load/agentfleet/cmd/agentfleet-server authz-matrix --execute "$@"
