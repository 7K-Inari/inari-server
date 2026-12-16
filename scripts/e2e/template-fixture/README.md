# Immutable E2E template fixture

`publish.sh` packages the `go-service` template from an exact stable
`inari-server` source commit and publishes two GHCR artifacts:

- `ghcr.io/7k-inari/e2e-templates/go-service:<version>-e2e.N`
- `ghcr.io/7k-inari/e2e-templates/index:<version>-e2e.N`

They exist only to exercise the HA scaffold reconcile path through the current
trusted-OCI-source contract. The source configuration marks them
`environment: development`, `trustTier: experimental`, and
`allowUnsigned: development-only`; these fixtures are not production content.

## Publish

Dispatch `.github/workflows/e2e-template-fixture.yml` with all three identities:

```sh
gh workflow run e2e-template-fixture.yml \
  --repo 7K-Inari/inari-release-bundle \
  -f server_sha=0f476e774bbdca1b8fec9be99ce74fbcad3bcdd2 \
  -f server_tag=v4.1.1 \
  -f fixture_version=0.1.0-e2e.1
```

The workflow verifies that the stable tag points at the full commit, runs the
server's real `TestSeedGoServiceRendersTenantContext`, decodes the generated
index with the server's exact contract package, and uploads `fixture.json` and
`templates.yaml` as evidence.

**Tags are immutable.** The publisher checks both tags before either push and
refuses to reuse an existing version. Increment `e2e.N` when the source or
publisher changes. Do not add or move `latest`, `stable`, or other aliases.

New GHCR packages default to private. Because the server fetches this public
source fixture without registry credentials, use the package links in the run
summary to make both packages public before pointing E2E at them. The workflow
reports their visibility explicitly. Consumers must pin the emitted index
**digest**, not its tag.

## Runtime consumers

- `scripts/e2e/stack/testdata/trusted-sources-e2e.yaml` is the local/kind source
  file. `installServer` turns it into a ConfigMap only for HA runs.
- `gitops/e2e/env-extras/trusted-sources.yaml` carries the same data for Argo;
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
bash scripts/tests/e2e-template-fixture_test.sh
```

The test uses a fake ORAS binary. It checks the generated strict-index content,
digest outputs, contract-validation invocation, and that reuse fails before a
second push. It never publishes anything.
