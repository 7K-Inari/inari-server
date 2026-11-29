# ADR 0018: Generic external audit-event ingestion

## Status

Accepted (BIL-5)

## Context

Trusted internal services need to attribute operational actions to the existing
append-only Inari audit log. The interactive audit API requires organization
membership, which a machine service intentionally does not possess. Adding
commercial event rules or direct database writers would violate the public and
private implementation boundary.

## Decision

Add `POST /api/v1/tenants/{org}/audit-events` as a generic machine-to-machine
append operation and permit the same identities to use the existing audit-list
operation without an interactive organization membership. Authentication still
uses the server's normal OIDC validation. Authorization additionally requires
an exact `INARI_AUDIT_SERVICE_IDENTITIES` OAuth client/subject pair and the
`audit` scope. The map is empty by default; no user-token or tenant-claim
fallback is accepted for machine ingestion.

The request contains an external event ID, actor, action, object type/ID, and an
opaque JSON object payload. The public server validates only generic identity,
size, and JSON bounds. It does not interpret plans, subscriptions, reasons,
entitlements, or any caller-specific payload fields.

A generic `audit_ingestions` ledger keys `(client_id, event_id)` and stores a
canonical request hash plus the resulting audit UUID. A matching replay returns
the original event; reusing the key with different content conflicts. Audit
append and ledger insertion share one PostgreSQL transaction, with an
in-transaction advisory lock serializing concurrent claims. Existing
append-only audit triggers remain unchanged.

The server owns `audit_events.created_at`. It records the authenticated machine
as `impersonator` while preserving the supplied actor for the trusted service's
attribution. Existing interactive audit reads and OpenFGA checks are unchanged.

## Consequences

- Private services can emit durable, idempotent operational audit events without
  database credentials or tenant membership.
- The public repository exposes only a generic event envelope and no commercial
  behavior.
- Callers must retain actor, origin, reason, and before/after values in their
  opaque payload when their own audit policy requires them.
- Audit delivery is synchronous and strongly consistent within the server
  database; callers can safely retry the same external event ID after an
  uncertain response.
