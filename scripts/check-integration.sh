#!/usr/bin/env bash
# Checks how an application uses RSAuth: `bash scripts/check-integration.sh ../my-app`.
# Finds the mistakes that a search can prove, and lists the code a person reviews by hand with
# docs/integration-review.md. Reads the application's tracked files and runs nothing of it.
set -euo pipefail

if [ $# -ne 1 ] || ! app=$(git -C "$1" rev-parse --show-toplevel 2>/dev/null); then
  echo "usage: $0 <path to the application's git checkout>" >&2
  exit 2
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

failed=0
fail() {
  failed=1
  echo "FAIL    $1"
  if [ -n "${2-}" ]; then printf '%s\n' "$2" | cut -c1-180 | sed 's/^/          /'; fi
}
# Tracked files that match; no match is no error, anything else is.
search() { git -C "$app" grep -InE "$@" || [ $? -eq 1 ]; }
source=('*.rs' ':!*test*')
# Drops hits inside a file's test module, which ends the file.
outside_tests() {
  while IFS=: read -r file line text; do
    start=$(grep -nE '^(pub(\(crate\))? )?mod test(s|ing) \{' "$app/$file" | head -n 1 | cut -d: -f1 || true)
    [ -n "$start" ] && [ "$line" -gt "$start" ] || printf '%s:%s:%s\n' "$file" "$line" "$text"
  done
}

manifests=$(search 'git *= *"[^"]*/rsauth"' -- '*Cargo.toml')
if [ -z "$manifests" ]; then
  echo "check-integration: $app does not depend on rsauth" >&2
  exit 2
fi

rev=$(sed -nE 's/.*(rev|tag) *= *"([^"]+)".*/\2/p' <<<"$manifests" | head -n 1)
if [ -z "$rev" ]; then
  fail "rsauth is not pinned by rev or tag" "$manifests"
elif ! git -C "$here" merge-base --is-ancestor "$rev" HEAD 2>/dev/null; then
  fail "the pinned rsauth ($rev) is not in this checkout's history: fetch it, or pin a released commit"
else
  echo "NOTE    pinned rsauth $rev is $(git -C "$here" rev-list --count "$rev..HEAD") commits behind; read the changelog for security entries"
fi

inner=$(search '^ *rsauth-(core|contracts|crypto|postgres|https|microsoft|oidc|opaque|smtp|axum|vault|webauthn) *[.=]' -- '*Cargo.toml')
[ -z "$inner" ] || fail "depends on an inner crate, not only on the rsauth facade" "$inner"

# The in-memory fakes accept every password, so no build that serves people may have them.
fakes=$(git -C "$app" ls-files -z -- '*Cargo.toml' | while IFS= read -r -d '' file; do
  awk -v file="$file" '/^\[/ { section = $0 }
    /^ *rsauth\b.*"testing"/ && section !~ /dev-dependencies/ { print file ": " $0 }' "$app/$file"
done)
[ -z "$fakes" ] || fail "the testing feature is on outside dev-dependencies" "$fakes"

# The database contract (ADR-025). Every other column and table is RSAuth's own.
contract='auth\.(users|_sqlx_migrations)\b|\bfrom +auth\.accounts_named *\('
contract+='|\breferences +auth\.sessions *\( *id *\) +on +delete +cascade'
contract+='|\breferences +auth\.vaults *\( *user_id *\)'
tables=$({
  search -i '\b(from|join|into|update|references|table) +(only +)?auth\.[a-z_]+' -- '*.sql' "${source[@]}" \
    | grep -viE "$contract" || true
  search -i '\b(into|update|delete from) +auth\.users\b|auth\.users\b.*\b(username|display_name|role|disabled_at|pending_since)\b' \
    -- '*.sql' "${source[@]}"
} | outside_tests)
[ -z "$tables" ] || fail "SQL on RSAuth's tables beyond the database contract" "$tables"

# An application with a server builds RsAuth; a client that only uses the vault stops here.
if [ -n "$(search 'RsAuth::builder' -- "${source[@]}")" ]; then
  [ -n "$(search '\.purge\(\)' -- "${source[@]}")" ] \
    || fail "nothing calls auth.service().purge(), so expired sessions and records stay"
  [ -n "$(search 'ConnectInfo|into_make_service_with_connect_info|client_ip' -- "${source[@]}")" ] \
    || fail "nothing passes the peer address on, so the limits per address do not work"

  # A secret in a tracked file outside the source is public: env samples, compose files, scripts,
  # documentation. The server has to know it to refuse it. References and placeholders are no
  # secret.
  assignment='(AUTH_(SETUP_TOKEN|ENCRYPTION_KEY|OPAQUE_SETUP|EMAIL_SECRET|MFA_KEY)(_PREVIOUS)?)(=|: +)["'"'"']?([^"'"'"'`[:space:]]+)'
  while IFS=: read -r file _ line; do
    [[ $line =~ $assignment ]] || continue
    name=${BASH_REMATCH[1]}
    value=${BASH_REMATCH[5]}
    case $value in '$'* | '<'* | *...*) continue ;; esac
    value=${value%%=*}
    [ -z "$value" ] || [ -n "$(git -C "$app" grep -lF -e "$value" -- "${source[@]}" || true)" ] \
      || fail "$file publishes a value for $name that the server does not refuse in production"
  done < <(search "^[[:space:]]*(- +|export +|ENV +)?[\"']?AUTH_[A-Z_]+(=|: +)" -- . ':!*.rs')
fi

review() {
  local found
  found=$(search "$2" -- "${source[@]}" | cut -d: -f1 | sort -u)
  [ -z "$found" ] || { echo "REVIEW  $1"; sed 's/^/          /' <<<"$found"; }
}
review "streams: does each one check its session and role again?" 'event-stream|Sse::new|WebSocketUpgrade'
review "personal access tokens: scope by method, and nothing lasting made with one?" 'ACCESS_TOKEN_PREFIX|access_tokens\(\)|\.scope\(Scope'
review "callers by identify: is a pending account refused?" '\.identify\('
review "account lookups: authorized first, and limited per caller?" '\.find_user\('
review "accounts by id: is_active(), or admits() for a lasting credential, not only is_disabled()?" 'is_disabled\(\)|disabled_at'
review "credentials of the application's own: do they end with the session or account?" 'Hmac|hmac::|[Tt]ickets?::|(device|api|share)_(key|token)'
review "server jobs on encrypted accounts: a fixed reason without content, no copy of the key kept, closed accounts left out?" '\.open_for\('
review "device memory: kept at Memory::place outside what a sign-out deletes, never taken from the server?" 'Memory::place|memoryPlace|Memory::new\(\)'

if [ "$failed" -ne 0 ]; then exit 1; fi
echo "check-integration: nothing found that a search can prove; review the files above by hand"
