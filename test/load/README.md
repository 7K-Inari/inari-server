# k6 load suite (W7 — plan §10, taxonomy §1.3 `load`)

Attach-only k6 scenarios for the existing e2e environment. They run only when
explicitly selected, never in normal PR or release gates; scheduled activation
is deferred. Threshold violations fail the selected run and retain native JUnit
evidence, but never block a release.

## Scenarios

| Script | Target | Profile (defaults) | Threshold gates (initial, conservative — calibrate after the first weekly runs) |
|---|---|---|---|
| `permissions-cache.js` | `GET /api/v1/me/permissions` as `e2e-viewer` (PEP tenant-cache hot path, inari-server decision 0010) | constant-arrival-rate 50 rps, 10m | `http_req_failed<1%`, `p(95)<500ms`, `checks>99%` |
| `login-storm.js` | Keycloak token endpoint (`/realms/inari/.../token`, direct grant, rotating personas) | ramp 0→30 VUs (2m), hold 8m, down 1m | `http_req_failed<2%`, `p(95)<2s`, `checks>99%` |
| `provisioning-outbox.js` | `POST /api/v1/tenants` write path + read-after-write materialization (the PostgreSQL outbox/worker delivery assertion) | 1 VU, ~20 creates over 5m, 15s pace | `http_req_failed<5%`, create `p(95)<5s`, `tenant_visible_seconds p(95)<10s`, `checks>95%` |

Load-created tenants use janitor-reapable slugs (`e2e-<runid>-load-<n>`) and
are deliberately not deleted by the scenario — decommission is a four-eyes
approval flow owned by the janitor CronWorkflow. `permissions-cache` uses
`e2e-viewer` (fixed `e2e-org` membership), not the outbox scenario's dev-admin
identity: dev-admin's permissions cost and response size grow with every
retained tenant it creates, which otherwise makes the next run self-poisoning.

`provisioning-outbox` accepts a fresh-create 2xx or the documented same-slug
409 as an idempotent create outcome; every other status, including arbitrary
5xx responses, fails the create check. Fresh and duplicate outcomes still
require read-back within 30s. Only fresh 2xx creates add
`tenant_visible_seconds` samples, and duplicate 409s are not reclassified in
`http_req_failed{endpoint:tenant-create}` or hidden from its existing threshold.

**kubeproxy/tunnel throughput is intentionally NOT covered** (W7 D4):
kubeproxy is disabled on the e2e env (`kubeproxy.enabled: false`) and the
tunnel chain stays docker-only (`inari-tests/manual/kubectl-tunnel.sh`).
The service-owned private `:9090/metrics` listener is reachable on that
harness's existing network without any public route. Native consumers in
`test/load/agentfleet/kubeproxy_metrics.go` validate its eight canonical
families, bounded labels/buckets, successful bytes, current state, heartbeat
failures, and actual series budget. They also retain the three canonical
measurement-only queries and validate self-healing RTO evidence. These helpers
do not activate a load scenario or change any recovery verdict: a live tunnel
run or restart/RTO measurement is `NOT_RUN` with a reason unless it was genuinely
executed under existing authorization.

**Login-storm safety:** the e2e realm must keep Keycloak brute-force
detection OFF (the KC default — realm-inari.json carries no securityDefenses
block). Do not enable `bruteForceProtected` on the e2e realm: a lockout
under load breaks every later suite leg that uses the personas.

## Files and layout

Everything in this directory is **flat on purpose**: the k6-run workflow
step mounts the scenario + libs into a ConfigMap (keys cannot contain
slashes), so imports are relative and flat (`./common.js`) — `k6 run` works
identically from a local checkout and inside the runner pod.

- `common.js` — contract env vars (`E2E_*`), KC direct-grant token helper
  (cached per VU, refresh on expiry/401), persona list, janitor-safe slug
  factory, the shared `handleSummary` builder.
- `k6-summary.js` — vendored jslib k6-summary 0.1.0 (MIT) so runner pods
  never egress to jslib.k6.io. Its `jUnit()` emits one plain pass/fail
  `<testcase>` per threshold — no `time` attributes, no `<skipped/>` — which
  portable JUnit consumers tolerate by construction (PRs #145/#147).
  Both the testsuite name and testcase classname are `k6.<scenario>`, keeping
  the three scenarios distinguishable in retained evidence.
  `handleSummary` also returns the `stdout` key (exporting it suppresses the
  console summary otherwise) and prints the JUnit between `---K6-JUNIT-*---`
  sentinels — the PRIMARY extraction path: the k6-run step reads it from the
  runner pod log (runner pods are already Completed at `stage=finished`, so
  `kubectl cp`/exec cannot work; the cp attempt remains only as a last
  resort for still-Running pathological pods).
- `testrun-template.yaml` — the TestRun manifest rendered by the workflow
  step (envsubst). Never set `spec.cleanup=post` (it would race the
  artifact extraction).

## Running locally

Only the k6 binary is needed (no cluster) — the env is reachable over the
public ingress:

```sh
export E2E_BASE_DOMAIN=inari-e2e.7kgroup.org E2E_KC_URL=https://auth-e2e.7kgroup.org \
  E2E_TENANT_SLUG=e2e-org E2E_RUN_ID=local-$(date +%s) E2E_SCENARIO=permissions-cache \
  E2E_PASSWORD=... E2E_OPERATOR_PASSWORD=... E2E_EDITOR_PASSWORD=... \
  E2E_VIEWER_PASSWORD=... E2E_MEMBER_PASSWORD=...
k6 run --include-system-env-vars permissions-cache.js
```

Shrink the shape with `LOAD_DURATION`/`LOAD_RATE`/`LOAD_VUS`/
`LOAD_PACE_SECONDS` (same knobs the workflow's `load-duration` parameter
sets for acceptance runs). Note `k6 inspect` needs
`--include-system-env-vars` explicitly (unlike `k6 run`). CI inspects all
three scenarios with the k6 1.7.0 image pinned by digest, dummy contract
values, a read-only checkout, and container networking disabled; this catches
init/options regressions without executing scenario functions or contacting
an environment. Run the focused non-network create-contract test from the
repository root:

```sh
node --test test/load/provisioning-outbox.test.mjs
```

**Do not run provisioning-outbox locally against the shared env without a
reason** — it creates real tenant orgs (janitor-reaped after the retention
window, but still churn). The read-only scenarios are harmless at small
shape.

## W3 server telemetry evidence (additive)

The server now privately exposes the canonical DB-backed
`inari_agent_sessions_active`, diagnostic-only `inari_agent_sessions_local`,
`inari_agent_command_roundtrip_duration_seconds`,
`inari_agent_sync_duration_seconds`,
`inari_agent_session_ownership_convergence_duration_seconds`, and
`inari_outbox_delivery_last_success_timestamp_seconds` families, plus the
standard Go/process collectors. The k6 scenarios and their existing thresholds
are unchanged. Agent-control command and gateway-ingestion evidence remains
separate; global session state is aggregated with `max`, never by summing pods
or using the local diagnostic. Quantile consumers aggregate histogram buckets,
not pod-level percentiles.

Offline unit/render checks are reported as **EXECUTED** only when their commands
actually run. Live 100/200-agent, directed two-pod, event-recovery, HA, and
revocation procedures remain **NOT RUN — prerequisite/authorized environment
unavailable** unless their existing guarded inputs and approvals are supplied.
No monitoring backend is installed and no release/HA/DR verdict is inferred
from these measurements.
