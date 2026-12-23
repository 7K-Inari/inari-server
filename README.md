# inari-server

Control plane for Inari: REST API/BFF, agent gRPC gateway, tenancy & identity, cluster registry, catalog service, orchestrator, cloud accounts, resources inventory, audit, approvals, notifications, extension host, fleet manager, policy service, tenant zone factory (plan §5.2).

Stack: Go, PostgreSQL, chi/Huma (REST/OpenAPI codegen), gRPC (agent gateway), OpenFGA (authz)

Part of the **Inari** multi-tenant Internal Developer Platform (GitHub org `7K-Inari`).
Canonical architecture & development plan: [inari-docs/docs/architecture/inari-platform-plan.md](https://github.com/7K-Inari/inari-docs/blob/main/docs/architecture/inari-platform-plan.md)

## Development

```sh
# Start dev dependencies (PostgreSQL, Keycloak with imported `inari` realm, OpenFGA)
docker compose -f docker-compose.dev.yaml up -d

# Run the server (config via INARI_* env vars, see internal/config)
make run

# Unit tests / integration tests (testcontainers; requires Docker)
make test
make test-integration

# Lint / container image
make lint
make docker

# Export the full REST surface to dist/openapi.yaml (build artifact, git-ignored;
# works offline — no PostgreSQL/Keycloak/OpenFGA required)
make export-openapi
```

## Extension declarations and canonical REST

Backend registration requires `spec.contracts.backend` with at least one supported `inari.plugin.v*` contract ID. UI registration requires `contracts.ui` with a supported host API and valid SDK SemVer range. Missing declarations fail with 422 `contract_required`; malformed and unsupported declarations remain distinct. Registration-time checks do not replace the runtime plugin handshake or support-set verification.

The canonical REST surface uses `/templates/{name}/runs` and `/scaffold-runs/{runId}`, plural `/identity/providers`, and `/audit-events` plus `/audit-events/export`. Legacy `/scaffolds`, singular `/identity/provider`, `/audit`, and `/audit/export` compatibility routes are removed. Contract packages are pinned from `inari-api`; post-reset evolution within existing packages is additive.

## Database baseline

The v1 schema is initialized by the single migration `internal/db/migrations/0001_v1_schema.sql` and supports **empty databases only**. Startup rejects legacy, newer, or otherwise unrecognized goose/schema state before mutation and reports manual recreate-the-environment instructions. It never drops or rewrites an existing database. Recreating a disposable dev/staging database is an explicit operator action requiring backup and coordination; there is no automatic reset or pre-v1 upgrade path.

Dev realm (`deploy/dev/keycloak/inari-realm.json`) ships user `dev-admin` / `dev-admin`, public client `inari-server` with the `organization` scope, and confidential client `inari-platform-admin` / `inari-dev-admin-client` (service account for Admin REST calls; grant its service account the realm-management `realm-admin` role once in the admin console). Get a token:

```sh
curl -s http://localhost:8081/realms/inari/protocol/openid-connect/token \
  -d grant_type=password -d client_id=inari-server \
  -d username=dev-admin -d password=dev-admin -d scope=openid | jq -r .access_token
```

Module boundaries: everything under `internal/<module>` is reachable only through its exported service interfaces; wiring lives in `cmd/inari-server/main.go`. Contract packages are pinned from `inari-api`. Internal events use the PostgreSQL transactional outbox and per-handler delivery workers; no broker is required for development.

The server image also provides bounded `outbox replay`, `outbox prune`, `authz rebuild`, and `authz verify` maintenance operations. See the [event and authorization maintenance runbook](https://github.com/7K-Inari/inari-docs/blob/main/docs/operator-guide/event-and-authorization-maintenance.md) for selection limits, backup/writer shutdown requirements, readiness, and pool budgets.
