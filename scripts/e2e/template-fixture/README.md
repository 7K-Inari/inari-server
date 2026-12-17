# Immutable E2E template fixture

`publish.sh` packages the `go-service` template from an exact stable
`inari-server` source commit and publishes two GHCR artifacts:

- `ghcr.io/7k-inari/e2e-templates/go-service:<version>-e2e.N`
- `ghcr.io/7k-inari/e2e-templates/index:<version>-e2e.N`

They exist only to exercise the HA scaffold reconcile path through the current
trusted-OCI-source contract. The source configuration marks them
`environment: development`, `trustTier: experimental`, and
`allowUnsigned: development-only`; these fixtures are not production content.

## Publication status

Live fixture publication is deferred. This repository owns the publisher and
its offline test, but no workflow currently publishes fixture artifacts. Any
reactivation needs a separately reviewed server-owned workflow that verifies
the stable tag, runs `TestSeedGoServiceRendersTenantContext`, decodes the index
with the exact contract package, and records `fixture.json`/`templates.yaml`.
Do not run `publish.sh` against a real registry without that approval.

**Tags are immutable.** The publisher checks both tags before either push and
refuses to reuse an existing version. Increment `e2e.N` when the source or
publisher changes. Do not add or move `latest`, `stable`, or other aliases.

New GHCR packages default to private. Because the server fetches this public
source fixture without registry credentials, use the package links in the run
summary to make both packages public before pointing E2E at them. The workflow
reports their visibility explicitly. Consumers must pin the emitted index
**digest**, not its tag.

## Runtime consumers

- `inari-tests/scripts/e2e/stack/testdata/trusted-sources-e2e.yaml` is the local/kind source
  file. `installServer` turns it into a ConfigMap only for HA runs.
- `inari-tests/gitops/e2e/env-extras/trusted-sources.yaml` carries the same data for Argo;
  `TestTrustedSourceConfigMapParity` prevents drift between the two.
- Both paths mount the file at `/etc/inari/sources.yaml` and use the pinned
  distroless image's world-writable `/var/tmp` for a per-pod ephemeral cache.
  No root-owned cache volume is needed.
- The API probe uses canonical template ID `e2e/go-service` and waits for its
  asynchronous source sync before the HA pod-kill assertion.

When refreshing the fixture, update the pinned index digest, the ConfigMap's
`inari.io/fixture-index-digest` annotation, and the source provenance together.
Argo env-prep waits for that annotation so it cannot mount a stale ConfigMap.

## Local publisher test

```sh
bash scripts/e2e/template-fixture/publish_test.sh
```

The test uses a fake ORAS binary. It checks the generated strict-index content,
digest outputs, contract-validation invocation, and that reuse fails before a
second push. It never publishes anything.
