# Release flow and release candidates

`release-please.yml` uses manifest PR-only mode (action v5.0.0 / release-please 17.6.0). It never tags or publishes. A maintainer merges the generated Release PR; `release.yml` is the sole push-to-main detector and invokes `publish.yml`. Do not add a second detector or tag-triggered publisher.

## Stable

The normal stable flow is unchanged. `publish.yml` builds and signs multi-arch server and kubeproxy images, generates/attests SBOMs and SLSA provenance, and publishes a cosign-signed OpenAPI OCI artifact. Exact `X.Y.Z`, major/minor, and `latest` tags are stable-only. After publishing, chart sync updates `charts/inari-server` in the release bundle.

`RELEASE_PLEASE_TOKEN` should be configured so opened/synchronize events on generated Release PRs trigger their normal checks.

## RC channel

The manifest config includes `versioning: prerelease`, package `prerelease-type: rc.1`, and stable default `prerelease: false`. To request an RC, open a normal PR that changes `prerelease` to `true` with a releasing conventional commit. Release-please proposes `X.Y.Z-rc.1`; fixes in the same window produce subsequent RC numbers. Merging the non-stable RC Release PR is still the human gate.

RC publication uses exactly the same build, cosign, SBOM, SLSA, and OpenAPI jobs. Only immutable `X.Y.Z-rc.N` tags are emitted; latest and major/minor aliases never move. The metadata job uploads `release-artifacts-<version>` containing:

- `sourceTag: vX.Y.Z-rc.N` and the full source commit;
- server, kubeproxy, and OpenAPI `sha256:` digests;
- channel and schema version.

The bundle consumes those values only through its reviewed `rc-candidate.lock.json`; no bundle E2E path uses server main or edge. Promotion is a separate stable cycle: set `prerelease: false`, then use the ordinary stable Release PR. Never retag an RC or merge a stable PR during an RC rehearsal.

See the [bundle RC operator runbook](https://github.com/7K-Inari/inari-release-bundle/blob/main/docs/release.md) for component-first sequencing, lock generation, E2E evidence, repair, and cleanup.
