# Agent fleet server fixtures and baseline runner

This directory owns the schema-valid dataset, resource-ref assignments, real extension `InvokeAction` driver, SQL/Prometheus collection, S1–S5 assertions, live manifests, and sanitized evidence for the pre-cleanup baseline. The simulator and its real protocol lifecycle live in `inari-agent/test/load/agentfleet`.

Generated bulk identities use the exact in-cluster h2c endpoint `http://inari-server.inari-e2e.svc.cluster.local:8080` (`AGENTFLEET_AGENT_STREAM_ADDRESS`) to avoid public-ingress bottlenecks during large syncs; registration/replay and directed mappings keep their separate public contracts. Large capability schemas are stored once in `capabilityTemplates` and referenced by per-agent `templateIndex` entries. The generator uploads the resulting dataset to the run-scoped private evidence object and creates a run-labeled delivery Secret without logging credentials. Each simulator downloads that object into an `emptyDir` and verifies the exact raw SHA-256 before startup; no oversized ConfigMap or dataset-presigning URL is used. The pod references the existing `harbor-docker-pull` imagePullSecret for the private simulator image without copying registry credentials into the manifest.

The 100 bulk identities are explicitly **not 100 independent tenant clusters** and are not registration-load measurements. One released-agent canary proves the real registration/ESO/Vault path and supplies the empirical payload/rate shape. S5 is the final 11-minute S1 overlay; S4 is the only restart. No candidate, HA/DR, headroom, or production-logic change belongs here.

## Offline checks

```sh
go test ./test/load/agentfleet/...
go test -race ./test/load/agentfleet/...
go test -tags=integration ./test/load/agentfleet/...
go build ./test/load/agentfleet/cmd/agentfleet-server
node --test test/load/provisioning-outbox.test.mjs
```

`scenarios.json` pins the approved numeric contract. Missing samples, metrics, shape provenance, or cleanup evidence produce failures, never passes. `SanitizeArtifact` rejects credential fields, JWTs, raw payloads, and org/cluster/user/command labels inside Prometheus label objects.

## Read-only preflight

```sh
test/load/agentfleet/preflight.sh \
  --expected-context=<approved-disposable-context> \
  --baseline-sha=<pre-cleanup-sha> --baseline-image-digest=sha256:<digest> \
  --capacity-approved --pg-stat-statements --native-openfga-metrics \
  --prometheus-cnpg --reset-owner-approved --backup-verified \
  --janitor-owner-approved --no-competing-load --token-ttl-proven --brute-force-off
```

Every flag is an attestation that the named evidence was independently checked. Preflight verifies the current context, `inari-e2e` namespace, and `inari-e2e.7kgroup.org` HTTPRoute host using read-only commands. It cannot suspend reset, install fixtures, or restart anything.

## Live baseline

Set the following through an approved secret-bearing environment, never in command arguments or committed files:

- `AGENTFLEET_DATABASE_URL`, `AGENTFLEET_KEYCLOAK_BASE_URL`, `AGENTFLEET_KEYCLOAK_ADMIN_CLIENT_ID`, `AGENTFLEET_KEYCLOAK_ADMIN_SECRET`.
- `AGENTFLEET_OPENFGA_URL`, `AGENTFLEET_OPENFGA_STORE_ID`, `AGENTFLEET_OPENFGA_MODEL_ID` (existing store/model only).
- `AGENTFLEET_PROMETHEUS_URL` and all `AGENTFLEET_*_APPROVED` / evidence variables used by `liveOptionsFromEnv`.
- `AGENTFLEET_AGENT_SHA`, `AGENTFLEET_SERVER_SHA`, `AGENTFLEET_SIMULATOR_IMAGE`, `AGENTFLEET_AGENT_REPOSITORY`, `AGENTFLEET_AGENT_TAG`.
- `AGENTFLEET_AGENT_CHART_PATH`, `AGENTFLEET_ESO_SECRET_STORE`, `AGENTFLEET_CONTROL_TOKEN_FILE`, and `E2E_PASSWORD` through the existing persona delivery.
- Approved absolute paths for `AGENTFLEET_BACKUP_COMMAND`, `AGENTFLEET_SUSPEND_RESET_COMMAND`, `AGENTFLEET_RESUME_RESET_COMMAND`, `AGENTFLEET_RESET_STATE_COMMAND`, and `AGENTFLEET_JANITOR_COMMAND`.
- `AGENTFLEET_EXTERNAL_ARTIFACT_BASE`, an absolute credential-free object-storage base URI. Raw files must be synced byte-for-byte to the referenced locations before publication; the manifest records each SHA-256 and byte size.

`AGENTFLEET_RESET_STATE_COMMAND` is read-only and prints JSON with `desiredState: "enabled"`, `schedule`, and RFC 3339 `nextRun`. The runner captures this together with desired deployment replicas and node scheduling before suspension, then requires exact observed restoration (including next-run configuration) after resume.

Then run:

```sh
test/load/agentfleet/baseline.sh --run-id=e2e-<utc>-load --org-id=<org-id>
```

Candidate S1–S5 reuses that captured shape and requires the complete sanitized
baseline manifest. Set `AGENTFLEET_TARGET_SHA` and
`AGENTFLEET_TARGET_IMAGE_DIGEST` to the deployed candidate identity in addition
to the shared approved environment inputs:

```sh
test/load/agentfleet/candidate.sh \
  --run-id=e2e-v1-candidate-<utc>-load-<sha> --org-id=<org-id> \
  --shape=<baseline-shape.json> --baseline-manifest=<baseline-manifest.json>
```

The runner rejects missing/incomplete S1–S5 evidence, incomplete baseline
cleanup, or a different shape SHA before preflight. A baseline scenario may be
PASS or FAIL; its measured result is preserved rather than hidden.

`validate --profile=200` generates only the fixed 200-agent/10,000-instance
diagnostic dataset. Release generation remains the default and is unchanged.
The diagnostic runner uses the same linked baseline shape and requires
`AGENTFLEET_DIAGNOSTIC_CAPACITY_APPROVED=true` in addition to the 100-agent
capacity attestation:

```sh
test/load/agentfleet/diagnostic.sh \
  --run-id=e2e-v1-diagnostic-<utc>-load-<sha> --org-id=<org-id> \
  --shape=<baseline-shape.json> --baseline-manifest=<baseline-manifest.json> \
  --profile=200
```

It runs a separately labeled 300-second S2-style peak with 100 active syncs.
These results are diagnostic headroom, not a hidden 100-cluster release gate.

## Events-2x diagnostic (TEST-ONLY; not a release gate)

The `events-2x` profile is a separate 100-agent/5,000-instance, one-hour diagnostic. It consumes authenticated closed-epoch S1 evidence with all four shards, 25 unique agents per shard, start/final counters, actual G0/G1 boundaries, activeSeconds, and digest-bound artifact references. Missing, tampered, mismatched, or historically unavailable inputs return **BLOCKED before preflight/mutation**; they are never estimated or backfilled. Post-start observation, finality, boundary, or timeout failures are **INCOMPLETE**, never a healthy zero.

```sh
test/load/agentfleet/diagnostic.sh \
  --run-id=e2e-v1-events2x-<utc>-load-<sha> --org-id=<org-id> \
  --shape=<baseline-shape.json> --baseline-manifest=<baseline-manifest.json> \
  --profile=events-2x --closed-epoch-evidence=<closed-epoch.json>
```

The canonical family ledger maps capability and status ticks to exactly halved intervals, shared-tick addon reports to the same status-tick halving, and extension ACK/NACK to a 150-second scheduler (offsets 0,150,…,3450, none at 3600). Other successful orchestration families block the run. Keepalive, token and connection metrics are outside successful-load targets; send-error families are not successful load. Full/empty syncs remain payload variants rather than independent rates.

Four simulator shards arm a common requested G0 and G1=G0+3600s with the merged StopProduction API. At G1, new admission closes; accepted pre-G1 commands, journal writes, terminal ACK/NACK and in-flight sends finish before final C1 counters are read. Final summaries must exactly reconcile to C1, and `activeSeconds=actual G1-actual G0` excludes quiescence, summary reads and drain. Post-G1/post-ack or unattributable production invalidates finality.

The report records target and achieved messages/s and bytes/s per family, payload distributions, dataset/shape/sampler/template digests, active windows, outbox lag/drain and clock uncertainty. No achieved-ratio, lag, drain, target, or S1–S5 threshold is added. `diagnostic COMPLETE` is possible only after all evidence and cleanup exist. Bottleneck reporting is `not_observed` only when no candidate is seen, otherwise `not_determinable` with unordered candidates; capacity is never called unlimited.

No local kind, simulator push, or `inari-e2e` contact is authorized by this implementation. Later execution requires G2, a healthy 100-cluster candidate, ordinary and separate diagnostic capacity attestation, private registry/run ownership, and a separate live-window decision.

`baseline.sh` registers signal handling through the Go command, runs backup/reset maintenance, the real canary, a fixed 15-minute shape capture, setup/warm-up, S1 with the S5 overlay, S2, S3, S4, and cleanup/restoration. Registration and the spent-token replay control use the dedicated `inari-e2e-gw.7kgroup.org` Connect RPC host while REST remains on `inari-e2e.7kgroup.org`. After registration, the harness patches only the persisted `secret-namespace` delivery metadata to the canary namespace and restarts the released agent; it never grants access to the platform agent's same-named Secret in `inari-e2e-agent`. The canary strips the `cluster:` type prefix from its ExternalSecret remote path to match the control plane's Vault key layout. Before the observer rollout, the harness supplies the required non-secret tenant, namespace, gateway, and Helm-watch arguments while the control token remains mounted through the environment. Before each canary rollout the harness copies the existing `harbor-docker-pull` Secret into the canary namespace without logging its data and links it to the canary ServiceAccount for the private observer image. Shape capture selects exactly one ready, non-terminating pod with the locked observer image, allocates its own loopback port instead of sharing the OpenFGA evidence listener, and fails explicitly if the port-forward child exits. Failures remain in the manifest. Any safety or measurement blocker stops before the next mutation.

Run `cleanup.sh` with the same environment and run ID after an interrupted run. It is idempotent and safe after partial setup. Final success requires zero residuals and restored reset/replica/node state.

## Evidence

Every baseline and candidate S1 now arms all four simulator shards with a common requested G0 and G1=G0+3600s. At G1 the runner closes production, waits for accepted work to quiesce, validates C0/C1 and final summaries, and writes `raw/<run-id>/S1/closed-epoch.json`. The authenticated package includes requested/actual boundaries, per-shard finality and clock-uncertainty evidence, 25 unique agents per shard, digest-bound raw shard status/summaries, target/source/simulator/template identities, and the exact activeSeconds reconciliation. A missing, early, non-final, or mismatched package fails S1 and blocks events-2x; no counter is inferred. The legacy W1 harness has no such collector, so the current strengthened harness must be used on both controlled runtime sides while their released server/agent identities remain distinct.

Raw shape templates, identity files, SQL/Prometheus snapshots, and k6 logs stay under the access-controlled `AGENTFLEET_ARTIFACT_ROOT/raw`. The only publishable output is the small sanitized `evidence/v1/<run-id>/manifest.json` produced by the runner. Hand that manifest and its external raw-artifact references to the architecture child for canonical publication; this task does not edit `inari-docs` or `inari-tests`.

### W3 canonical service evidence

S2 collects the registered command availability and total-roundtrip p95/p99
queries. S2–S4 collect gateway ingestion availability and fleet-resync
queries, while relevant 100/200-agent scenarios retain global-session,
outbox, ownership-histogram, and authorization evidence. Every raw PromQL
expression and response is retained; optional `serviceMetricEvidence` summaries
preserve all operation/handler samples without changing `ScenarioMetrics`,
`scenarios.json`, or `EvaluateScenario`. Quantiles use `_bucket` series grouped
by `le` and their declared operation/handler labels. Command and ingestion
artifacts are separate and all service queries select
`service_name="inari-server"`.

`query-global-agent-sessions-max` is compared with a direct
`SELECT count(*) ... WHERE expires_at > now()` at collection time. This checks
actual 100-agent, diagnostic-200, expiry, and replacement state rather than
assuming a healthy constant. `inari_agent_sessions_local` is never used for the
comparison and global pod values are combined with `max`, never `sum`.

Directed two-pod runs additionally resolve the named `metrics` container port
and own loopback-only forwards `127.0.0.1:18501` and `127.0.0.1:18502`; the
existing 18301/18302 application and 18401/18402 control addresses are
unchanged. Both private scrapes retain resource identity, canonical
types/buckets, and forbidden-label validation. The evidence compares both
global values with the current DB count, checks that stale local state drains,
and records ownership histogram counts. It remains optional in old manifests
and never promotes `DirectedClaimScope` or `OwnershipGateSatisfied`.

Isolated event recovery collects max outbox-last-success staleness by handler
as optional sanitized evidence. `outboxFreshnessStatus` is `EXECUTED` only when
that query succeeds; otherwise it is `NOT_RUN`. Missing freshness never changes
the existing all-delivered/drain verdict. Authorization revocation continues to
reuse `query-authz-reconciliation-staleness` and the external runbook; it is
**NOT RUN** without the separately authorized live procedure. Offline mock,
httptest, render, and test-DB checks are not live 100/200, HA, DR, or revocation
evidence.

## Event-recovery harness (TEST-ONLY; not live approval)

The `event-recovery` disruption case composes a same-package `cmd/inari-server` integration-test victim, an ordinary server survivor, a dedicated migrated PostgreSQL database and an existing OpenFGA store. The helper exists only in `_test.go` and is selected only by `INARI_TEST_EVENT_RECOVERY_HELPER=event-recovery-before-outcome-v1`; production sources and the ordinary binary do not contain that control. No production fault flag, database trigger, chart or public image is introduced.

A run-owned logical `test_decoding` slot is created before the target append/claim and retains committed Claim/Renew/Complete records in LSN/capture order. Complete clears the mutable row, so current-row polling is not accepted as claim evidence. The final persisted victim expiry is read after externally proven SIGKILL and before survivor startup, including every committed renewal. The crash target and all 64 unique backlog events must each be DELIVERED with exactly one visible effect; the target has exactly two attempts and one natural-expiry redelivery. Steady oldest-event lag p95/max remain bounded by 10s/30s and all-delivered post-loss drain by 300s. `claim_expired` uses an explicitly isolated run-local metric baseline/final delta, never a shared global total.

The future guarded entrypoint is:

```sh
test/load/agentfleet/disruption.sh --case=event-recovery --run-id=e2e-<run>-load
```

In addition to the shared approved inputs, it requires absolute `AGENTFLEET_RECOVERY_TEST_BINARY` and `AGENTFLEET_SERVER_BINARY` paths, `AGENTFLEET_OPENFGA_STORE_NAME`, an isolated `AGENTFLEET_RECOVERY_PROMETHEUS_URL` with `AGENTFLEET_RECOVERY_METRICS_ISOLATED=true`, and an approved idempotent `AGENTFLEET_RECOVERY_CLEANUP_COMMAND` owning only the run-scoped DB/FGA/process resources. The command is not a public release or registry path. Raw event IDs, claim tokens, owners and CDC records stay protected; public manifests contain only aggregate counts, digests, timings and cleanup.

No local kind is allowed. Use GitHub Actions for kind and long integration suites, coordinate before any long local testcontainers run, and do not contact `inari-e2e` without separate G2/candidate-lock/live-window approval. Current implementation and CI status are not live event-recovery evidence.

## Directed-stream transport composition (TEST-ONLY)

The `directed-stream` case consumes the agent `directed-run` mapping contract to force one real identity through two explicitly selected server pods. It requires distinct `--server-pod-a` and `--server-pod-b` names, exact target SHA/image digest, an absolute `AGENTFLEET_AGENT_BINARY`, and its matching `AGENTFLEET_AGENT_BINARY_SHA256`. The binary digest is checked before preflight; no registry or simulator image is used.

```sh
test/load/agentfleet/disruption.sh --execute \
  --run-id=e2e-<approved-run>-load-directed --org-id=<approved-org> \
  --case=directed-stream \
  --server-pod-a=<explicit-pod-a> --server-pod-b=<explicit-pod-b>
```

The composer resolves both pods to distinct UIDs, ready `server` containers, named `http` ports, `deployment/inari-server` ownership, exact image digests, and unambiguous per-pod `INARI_AGENT_INSTANCE_ID` values. It starts owned `kubectl port-forward pod/<name>` children and real host-side agent children using one mounted identity and separate versioned mappings. It never substitutes a Service, Deployment, ingress, load balancer, fake transport, or fake protocol client.

For each leg, a real summary must report a live connection and the database must show one live `agent_sessions` generation owned by the selected pod. Pod A must be observed before leg B starts; pod B must then own a distinct generation while leg A remains alive. Pod UID/image/owner identity is re-resolved, and any third ownership change before controlled stop, dead child, wrong owner, duplicate generation, missing summary, or incomplete artifact fails the run. Raw pod/owner/session evidence is private and digest-linked; public manifests contain hashes and `ownershipGateSatisfied=false`.

A PASS is **directed-transport-only**. It does not satisfy the full W6 ownership gate, old-owner drain, stale renewal/release, owner death, REST availability, command loss, 42-second convergence, or 30-second reconnect requirements. Those belong to a later separately authorized ownership consumer.

Every child and listener is stopped on success, failure, cancellation, and partial setup. Only selected fixture clients/tuples/rows and owned host resources are removed; full-fleet cleanup is not reused. The full release dataset remains available for agent validation while only the selected cluster and its 50 instances are provisioned. Nightly reset, replica/node state, final health, and residual checks are mandatory. No local kind, simulator push, or `inari-e2e` contact is authorized without the separate G2/candidate-lock/live-window decision.

## DR permissionMatrix runner (read-only)

The `authz-matrix` command reuses the complete PostgreSQL/Keycloak source, `Rebuilder.Verify`, canonical `ModelV1`, and `OpenExistingOpenFGAStore`. It never creates a store/model, migrates PostgreSQL, writes tuples or emits the DR five-check document. Its only product is `inari.authz-permission-matrix/v1` permissionMatrix evidence; PITR, RPO/RTO, rebuild, replay, canonical smoke and agent reconnect remain independent owner checks.

Before execution, the recovery owner supplies:

- a pre-registered `inari.dr-authorization-fixture/v1` with issuing owner, source/model/schema identity, capture timestamp and immutable pre-deletion artifact references;
- an `inari.dr-authorization-binding/v1` linking the exact fixture digest to the exact recovered run manifest and approved break-glass inventory;
- digest/byte-verified `inari.dr-pre-deletion-evidence/v1` proving every tombstone existed and supplying its observed positive controls.

The matrix uses explicit Cartesian/applicability rules and stable unique row keys for active/empty/deleted organizations, current/deleted teams, every parent type/edge, platform admins and resource-target grants. Every actual direct superuser is added to the `org_creator` Check universe, including an actual-only subject absent from fixture personas; actual tuples never become expected state. Undeclared grants fail closed. Direct superuser Check rows remain excluded/reported, and the reviewed `org_creator` dependency is handled only by authenticated break-glass evidence.

All generated rows must execute and succeed: expected=generated=executed=succeeded, with zero unexpected allows/denies, ListObjects differences or row errors. Raw identities, tuples, rows and provenance remain access-controlled and digest-linked. Public output contains only counts, versions, digests, timestamps, status and artifact references.

The future guarded entrypoint is:

```sh
test/load/agentfleet/authz-matrix.sh --run-id=e2e-<recovered-run>-load
```

Required environment inputs are `AGENTFLEET_AUTHZ_FIXTURE`, `AGENTFLEET_AUTHZ_BINDING`, `AGENTFLEET_AUTHZ_PRE_DELETION_EVIDENCE`, `AGENTFLEET_AUTHZ_TRUSTED_PRE_REGISTERED_MANIFEST_SHA256`, `AGENTFLEET_AUTHZ_RECOVERED_RUN_MANIFEST_SHA256`, and `AGENTFLEET_AUTHZ_DATABASE_SCHEMA_VERSION` (normally `v1`). Existing `AGENTFLEET_DATABASE_URL`, Keycloak admin and OpenFGA endpoint/store-name inputs are reused. Read-only preflight and all G2/live gates remain mandatory; no current execution or recovery claim is implied.
