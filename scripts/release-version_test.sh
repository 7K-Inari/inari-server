#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
SCRIPT=scripts/release-version.sh
failures=0

check_eq() {
  local name=$1 expected=$2 actual=$3
  if [[ "$actual" == "$expected" ]]; then
    echo "ok: $name"
  else
    printf 'FAIL: %s\nexpected:\n%s\nactual:\n%s\n' "$name" "$expected" "$actual" >&2
    failures=$((failures + 1))
  fi
}

check_rejected() {
  local name=$1
  shift
  if "$SCRIPT" "$@" >/dev/null 2>&1; then
    echo "FAIL: $name" >&2
    failures=$((failures + 1))
  else
    echo "ok: $name"
  fi
}

check_eq "stable channel" stable "$("$SCRIPT" channel 1.2.3)"
check_eq "RC channel" rc "$("$SCRIPT" channel 1.2.3-rc.10)"
check_eq "stable tags retain aliases" $'example.test/server:1.2.3\nexample.test/server:1.2\nexample.test/server:latest' \
  "$("$SCRIPT" tags example.test/server 1.2.3)"
check_eq "RC tags are immutable and exact" 'example.test/server:1.2.3-rc.10' \
  "$("$SCRIPT" tags example.test/server 1.2.3-rc.10)"

for version in 1.2.3-rc.0 1.2.3-rc.01 1.2.3-rc 1.2.3-beta.1 edge main-abc latest 1.02.3 '1.2.3;echo-pwned'; do
  check_rejected "reject $version" validate "$version"
done

sha=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
digest_a=sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
digest_b=sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
check_eq "manifest is canonical and records source and digests" \
  '{"artifacts":{"image":"'"$digest_a"'","openApi":"'"$digest_b"'"},"channel":"rc","schemaVersion":1,"sourceSha":"'"$sha"'","sourceTag":"v1.2.3-rc.1","version":"1.2.3-rc.1"}' \
  "$("$SCRIPT" manifest 1.2.3-rc.1 "$sha" "openApi=$digest_b" "image=$digest_a")"
check_rejected "manifest rejects malformed digest" manifest 1.2.3-rc.1 "$sha" image=sha256:bad
check_rejected "manifest rejects malformed source SHA" manifest 1.2.3-rc.1 abc "image=$digest_a"

if (( failures > 0 )); then
  echo "$failures release-version test(s) failed" >&2
  exit 1
fi
echo "all release-version tests passed"
