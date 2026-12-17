#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../../.."

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/server/templates/go-service/skeleton" "$work/bin" "$work/state" "$work/out"
printf 'version: 0.1.0\nchannel: stable\n' > "$work/server/templates/go-service/template.yaml"
printf '{}\n' > "$work/server/templates/go-service/schema.json"
printf 'package main\n' > "$work/server/templates/go-service/skeleton/main.go"

cat > "$work/bin/oras" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_ORAS_LOG"
cmd=$1
ref=$2
repo=${ref%:*}
key=$(printf '%s' "$repo" | md5sum | cut -d' ' -f1)
state="$FAKE_ORAS_STATE/$key"
case "$cmd" in
  resolve)
    test -f "$state"
    cat "$state"
    ;;
  push)
    if [[ "$repo" == */go-service ]]; then
      printf 'sha256:%064d\n' 0 | tr '0' 'a' > "$state"
    else
      printf 'sha256:%064d\n' 0 | tr '0' 'b' > "$state"
    fi
    ;;
  *) exit 2 ;;
esac
EOF
cat > "$work/bin/go" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >> "$FAKE_GO_LOG"
EOF
chmod +x "$work/bin/oras" "$work/bin/go"

export PATH="$work/bin:$PATH"
export FAKE_ORAS_LOG="$work/oras.log" FAKE_GO_LOG="$work/go.log" FAKE_ORAS_STATE="$work/state"
export SERVER_ROOT="$work/server"
export SERVER_SHA=0f476e774bbdca1b8fec9be99ce74fbcad3bcdd2
export SERVER_TAG=v4.1.1
export FIXTURE_VERSION=0.1.0-e2e.1
export PUBLISHER_SHA=5521cd58ca9daa558932bc57f153838930888360
export PUBLISHER_RUN_ID=48123456789
export PUBLISHER_RUN_ATTEMPT=1
export PUBLISHER_RUN_URI=https://github.com/7K-Inari/inari-server/actions/runs/48123456789
export PUBLISHER_JOB_ID=publish
export GITHUB_OUTPUT="$work/github-output"
export OUTPUT_DIR="$work/out"

bash scripts/e2e/template-fixture/publish.sh

grep -q '^template-ref=ghcr.io/7k-inari/e2e-templates/go-service@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa$' "$GITHUB_OUTPUT"
grep -q '^index-ref=ghcr.io/7k-inari/e2e-templates/index@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb$' "$GITHUB_OUTPUT"
grep -q 'kind: TemplateIndex' "$work/out/templates.yaml"
grep -q 'version: "0.1.0"' "$work/out/templates.yaml"
grep -q 'sourceSha: "0f476e774bbdca1b8fec9be99ce74fbcad3bcdd2"' "$work/out/templates.yaml"
grep -q 'workflowPath: ".github/workflows/release.yml"' "$work/out/templates.yaml"
grep -q 'workflowPath: ".github/workflows/release-oci.yml"' "$work/out/templates.yaml"
grep -q '"workflow": ".github/workflows/e2e-template-fixture.yml"' "$work/out/fixture.json"
grep -q '"repository": "7K-Inari/inari-server"' "$work/out/fixture.json"
grep -q 'name: validate-template' "$work/out/templates.yaml"
grep -q 'status: passed' "$work/out/templates.yaml"
grep -q '^run ' "$FAKE_GO_LOG"

if bash scripts/e2e/template-fixture/publish.sh >"$work/reuse.log" 2>&1; then
  echo 'immutable tag reuse unexpectedly succeeded' >&2
  exit 1
fi
grep -q 'already exists; choose a new fixture version' "$work/reuse.log"
if [ "$(grep -c '^push ' "$FAKE_ORAS_LOG")" -ne 2 ]; then
  echo 'tag reuse performed another push' >&2
  exit 1
fi

echo 'E2E template fixture publisher checks passed'
