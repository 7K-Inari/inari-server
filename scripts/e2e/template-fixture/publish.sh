#!/usr/bin/env bash
# Publish one immutable, development-only template fixture and its strict index.
# Existing tags are never reused: a content change requires a new e2e.N suffix.
set -euo pipefail

for key in SERVER_ROOT SERVER_SHA SERVER_TAG FIXTURE_VERSION PUBLISHER_SHA \
  PUBLISHER_RUN_ID PUBLISHER_RUN_ATTEMPT PUBLISHER_RUN_URI PUBLISHER_JOB_ID GITHUB_OUTPUT; do
  if [ -z "${!key:-}" ]; then
    echo "$key is required" >&2
    exit 1
  fi
done

oras_bin=${ORAS_BIN:-oras}
output_dir=${OUTPUT_DIR:-${RUNNER_TEMP:-/tmp}/inari-e2e-template-fixture}
template_dir="$SERVER_ROOT/templates/go-service"
base_repo=ghcr.io/7k-inari/e2e-templates
template_repo=$base_repo/go-service
index_repo=$base_repo/index
# The strict contract assigns fixed producer workflow identities per role.
# Unsigned development admission does not verify these signatures; the actual
# dispatch identity is preserved separately in fixture.json.
index_workflow_path=.github/workflows/release.yml
template_workflow_path=.github/workflows/release-oci.yml
publisher_workflow_path=.github/workflows/e2e-template-fixture.yml

[[ "$SERVER_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo 'SERVER_SHA must be a full lowercase commit' >&2; exit 1; }
[[ "$PUBLISHER_SHA" =~ ^[0-9a-f]{40}$ ]] || { echo 'PUBLISHER_SHA must be a full lowercase commit' >&2; exit 1; }
[[ "$SERVER_TAG" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo 'SERVER_TAG must be a stable vX.Y.Z tag' >&2; exit 1; }
[[ "$FIXTURE_VERSION" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-e2e\.[1-9][0-9]*$ ]] || { echo 'FIXTURE_VERSION must be X.Y.Z-e2e.N' >&2; exit 1; }
[[ "$PUBLISHER_RUN_ID" =~ ^[0-9]+$ ]] || { echo 'PUBLISHER_RUN_ID must be numeric' >&2; exit 1; }
[[ "$PUBLISHER_RUN_ATTEMPT" =~ ^[1-9][0-9]*$ ]] || { echo 'PUBLISHER_RUN_ATTEMPT must be positive' >&2; exit 1; }

for path in template.yaml schema.json skeleton; do
  if [ ! -e "$template_dir/$path" ]; then
    echo "template fixture is missing $path" >&2
    exit 1
  fi
done

template_version=$(awk -F ': *' '/^version:/ {gsub(/"/, "", $2); print $2; exit}' "$template_dir/template.yaml")
template_channel=$(awk -F ': *' '/^channel:/ {gsub(/"/, "", $2); print $2; exit}' "$template_dir/template.yaml")
if [ -z "$template_version" ] || [ -z "$template_channel" ]; then
  echo 'template version and channel are required' >&2
  exit 1
fi
if [[ "$FIXTURE_VERSION" != "$template_version"-e2e.* ]]; then
  echo "fixture version $FIXTURE_VERSION does not extend template version $template_version" >&2
  exit 1
fi

# Check both tags before publishing either artifact. This also prevents a
# partially reused fixture pair when only one tag already exists.
for repo in "$template_repo" "$index_repo"; do
  if "$oras_bin" resolve "$repo:$FIXTURE_VERSION" >/dev/null 2>&1; then
    echo "$repo:$FIXTURE_VERSION already exists; choose a new fixture version" >&2
    exit 1
  fi
done

# The validation lane recorded below is real work, not synthetic evidence.
(
  cd "$SERVER_ROOT"
  go test ./internal/scaffold -run '^TestSeedGoServiceRendersTenantContext$' -count=1
)

(
  cd "$template_dir"
  "$oras_bin" push "$template_repo:$FIXTURE_VERSION" \
    --artifact-type application/vnd.inari.template.v1 .
)
template_digest=$("$oras_bin" resolve "$template_repo:$FIXTURE_VERSION")
[[ "$template_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'invalid template digest' >&2; exit 1; }

mkdir -p "$output_dir"
cat > "$output_dir/templates.yaml" <<EOF
apiVersion: inari.dev/v1
kind: TemplateIndex
mediaType: application/vnd.inari.template.index.v1+yaml
sourceSha: "$SERVER_SHA"
sourceRef: "refs/tags/$SERVER_TAG"
producer:
  workflowPath: "$index_workflow_path"
  workflowSha: "$PUBLISHER_SHA"
  runId: "$PUBLISHER_RUN_ID"
  runAttempt: $PUBLISHER_RUN_ATTEMPT
  runUri: "$PUBLISHER_RUN_URI"
templates:
  - name: go-service
    version: "$template_version"
    packageVersion: "$template_version"
    channel: $template_channel
    type: template
    description: "Development-only E2E Go HTTP service fixture"
    ociRef: "$template_repo:$FIXTURE_VERSION"
    digest: "$template_digest"
    sourceSha: "$SERVER_SHA"
    releaseTag: "go-service-v$FIXTURE_VERSION"
    mediaType: application/vnd.inari.template.v1
    producer:
      workflowPath: "$template_workflow_path"
      workflowSha: "$PUBLISHER_SHA"
      runId: "$PUBLISHER_RUN_ID"
      runAttempt: $PUBLISHER_RUN_ATTEMPT
      runUri: "$PUBLISHER_RUN_URI"
    lanes:
      - name: validate-template
        required: true
        status: passed
        runId: "$PUBLISHER_RUN_ID"
        jobId: "$PUBLISHER_JOB_ID"
        sourceSha: "$SERVER_SHA"
EOF

# Decode with the exact contract used by inari-server before publishing the
# index. The temporary Go file is validation tooling, not a server change.
cat > "$output_dir/validate.go" <<'EOF'
package main

import (
	"fmt"
	"os"

	trustedsource "github.com/7K-Inari/inari-api/contract/trustedsource/v1"
)

func main() {
	if len(os.Args) != 2 {
		panic("index path required")
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	index, err := trustedsource.DecodeIndex(raw)
	if err != nil {
		panic(err)
	}
	if index.Kind != trustedsource.TemplateIndexKind || len(index.Templates) != 1 {
		panic("expected one go-service template index entry")
	}
	entry := index.Templates[0]
	if entry.Name != "go-service" || entry.Digest == "" || entry.OCIRef == "" || entry.MediaType != "application/vnd.inari.template.v1" {
		panic(fmt.Sprintf("invalid template entry: %+v", entry))
	}
}
EOF
(
  cd "$SERVER_ROOT"
  go run "$output_dir/validate.go" "$output_dir/templates.yaml"
)

(
  cd "$output_dir"
  "$oras_bin" push "$index_repo:$FIXTURE_VERSION" \
    --artifact-type application/vnd.inari.template.index.v1+yaml \
    templates.yaml:text/yaml
)
index_digest=$("$oras_bin" resolve "$index_repo:$FIXTURE_VERSION")
[[ "$index_digest" =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'invalid index digest' >&2; exit 1; }

cat > "$output_dir/fixture.json" <<EOF
{
  "schemaVersion": 1,
  "environment": "development",
  "serverSha": "$SERVER_SHA",
  "serverTag": "$SERVER_TAG",
  "fixtureVersion": "$FIXTURE_VERSION",
  "templateRef": "$template_repo@$template_digest",
  "indexRef": "$index_repo@$index_digest",
  "publisher": {
    "repository": "7K-Inari/inari-release-bundle",
    "workflow": "$publisher_workflow_path",
    "workflowSha": "$PUBLISHER_SHA",
    "runId": "$PUBLISHER_RUN_ID",
    "runAttempt": $PUBLISHER_RUN_ATTEMPT,
    "runUri": "$PUBLISHER_RUN_URI"
  }
}
EOF

{
  echo "template-ref=$template_repo@$template_digest"
  echo "template-digest=$template_digest"
  echo "index-ref=$index_repo@$index_digest"
  echo "index-digest=$index_digest"
} >> "$GITHUB_OUTPUT"

printf 'published immutable development fixture %s\n' "$index_repo@$index_digest"
