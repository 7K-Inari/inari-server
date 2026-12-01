#!/usr/bin/env bash
# Validate release versions and derive immutable/stable publication metadata.
set -euo pipefail

stable_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'
rc_re='^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)-rc\.[1-9][0-9]*$'

fail() {
  echo "release-version: $*" >&2
  exit 1
}

channel_for() {
  local version=${1:-}
  if [[ "$version" =~ $stable_re ]]; then
    echo stable
  elif [[ "$version" =~ $rc_re ]]; then
    echo rc
  else
    fail "unsupported version '$version' (expected X.Y.Z or X.Y.Z-rc.N)"
  fi
}

validate_image() {
  [[ "${1:-}" =~ ^[a-zA-Z0-9][a-zA-Z0-9./_-]*$ ]] || fail "invalid image repository '$1'"
}

command=${1:-}
case "$command" in
  validate)
    [[ $# -eq 2 ]] || fail "usage: validate VERSION"
    channel_for "$2" >/dev/null
    ;;
  channel)
    [[ $# -eq 2 ]] || fail "usage: channel VERSION"
    channel_for "$2"
    ;;
  tags)
    [[ $# -eq 3 ]] || fail "usage: tags IMAGE VERSION"
    image=$2
    version=$3
    validate_image "$image"
    channel=$(channel_for "$version")
    printf '%s:%s\n' "$image" "$version"
    if [[ "$channel" == stable ]]; then
      printf '%s:%s\n' "$image" "${version%.*}"
      printf '%s:latest\n' "$image"
    fi
    ;;
  manifest)
    [[ $# -ge 4 ]] || fail "usage: manifest VERSION SOURCE_SHA ARTIFACT=DIGEST..."
    version=$2
    source_sha=$3
    shift 3
    channel=$(channel_for "$version")
    [[ "$source_sha" =~ ^[a-f0-9]{40}$ ]] || fail "source SHA must be a full lowercase commit"
    artifacts='{}'
    for pair in "$@"; do
      [[ "$pair" == *=* ]] || fail "artifact must be NAME=DIGEST"
      key=${pair%%=*}
      digest=${pair#*=}
      [[ "$key" =~ ^[a-z][a-zA-Z0-9]*$ ]] || fail "invalid artifact name '$key'"
      [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || fail "invalid digest for '$key'"
      artifacts=$(jq -c --arg key "$key" --arg digest "$digest" '. + {($key): $digest}' <<<"$artifacts")
    done
    jq -cnS \
      --arg version "$version" \
      --arg channel "$channel" \
      --arg source_sha "$source_sha" \
      --argjson artifacts "$artifacts" \
      '{schemaVersion: 1, version: $version, channel: $channel, sourceTag: ("v" + $version), sourceSha: $source_sha, artifacts: $artifacts}'
    ;;
  *)
    fail "usage: release-version.sh {validate|channel|tags|manifest} ..."
    ;;
esac
