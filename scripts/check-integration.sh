#!/usr/bin/env bash
# Checks how an application uses RSAuth: `bash scripts/check-integration.sh ../my-app`.
# Finds the mistakes that a search can prove, and lists the code a person reviews by hand with
# docs/integration-review.md. Reads the application's tracked files and runs nothing of it.
# Needs cargo and node.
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

# Cargo reads the manifests, so that every way of writing a dependency counts. `--no-deps` runs and
# fetches nothing, and it starts here so that the application's `.cargo` settings are not read.
# One line for each finding: a kind, a tab, then the text.
dependencies=$(git -C "$app" ls-files -z -- 'Cargo.toml' '*/Cargo.toml' \
  | APP="$app" HERE="$here" node -e '
const { execFileSync } = require("node:child_process");
const { readFileSync } = require("node:fs");
const { join, relative } = require("node:path");
const { APP, HERE } = process.env;
const seen = new Set();
for (const manifest of readFileSync(0, "utf8").split("\0").filter(Boolean)) {
  const path = join(APP, manifest);
  if (seen.has(path)) continue;
  let metadata;
  try {
    metadata = JSON.parse(execFileSync("cargo",
      ["metadata", "--no-deps", "--format-version", "1", "--manifest-path", path],
      { cwd: HERE, encoding: "utf8", maxBuffer: 64 << 20, stdio: ["ignore", "pipe", "pipe"] }));
  } catch (error) {
    const reason = String(error.stderr || error.message).trim().split("\n")[0];
    console.log(`unread\t${manifest}: ${reason}`);
    continue;
  }
  for (const pkg of metadata.packages) {
    if (seen.has(pkg.manifest_path)) continue;
    seen.add(pkg.manifest_path);
    const file = relative(APP, pkg.manifest_path);
    const ours = pkg.dependencies.filter((dep) =>
      /^rsauth(-|$)/.test(dep.name) && /^git\+[^?#]*\/rsauth(\.git)?\/?([?#]|$)/.test(dep.source));
    for (const dep of ours) {
      const pin = /[?&](?:rev|tag)=([^&#]+)/.exec(dep.source);
      console.log(pin ? `pin\t${decodeURIComponent(pin[1])}` : `unpinned\t${file}: ${dep.name}`);
      if (dep.name !== "rsauth") console.log(`inner\t${file}: ${dep.name}`);
      if (dep.kind !== "dev" && dep.features.includes("testing"))
        console.log(`testing\t${file}: ${dep.name}`);
    }
    // A feature of the application can turn it on too: follow those that are on by default.
    const names = new Set(ours.map((dep) => dep.rename || dep.name));
    const on = ["default"];
    for (let i = 0; i < on.length; i++) {
      for (const value of pkg.features[on[i]] || []) {
        const [name, feature] = value.split("/");
        if (feature === "testing" && names.has(name.replace("?", "")))
          console.log(`testing\t${file}: the default features turn on ${value}`);
        else if (feature === undefined && !on.includes(value)) on.push(value);
      }
    }
  }
}
')
found() { awk -F'\t' -v kind="$1" '$1 == kind { print $2 }' <<<"$dependencies" | sort -u; }

unread=$(found unread)
[ -z "$unread" ] || fail "cargo cannot read a manifest, so its dependencies are unchecked" "$unread"
if [ -z "$(found pin)$(found unpinned)" ]; then
  [ -z "$unread" ] || exit 1
  echo "check-integration: $app does not depend on rsauth" >&2
  exit 2
fi

unpinned=$(found unpinned)
[ -z "$unpinned" ] || fail "rsauth is not pinned by rev or tag" "$unpinned"
while IFS= read -r rev; do
  [ -n "$rev" ] || continue
  if ! git -C "$here" merge-base --is-ancestor "$rev" HEAD 2>/dev/null; then
    fail "the pinned rsauth ($rev) is not in this checkout's history: fetch it, or pin a released commit"
  else
    echo "NOTE    pinned rsauth $rev is $(git -C "$here" rev-list --count "$rev..HEAD") commits behind; read the changelog for security entries"
  fi
done <<<"$(found pin)"

inner=$(found inner)
[ -z "$inner" ] || fail "depends on an inner crate, not only on the rsauth facade" "$inner"

# The in-memory fakes accept every password, so no build that serves people may have them.
fakes=$(found testing)
[ -z "$fakes" ] || fail "the testing feature is on outside dev-dependencies" "$fakes"

# The database contract (ADR-025). Every other column and table is RSAuth's own.
# A search of one line at a time: SQL over several lines, or built at run time, is for the review.
# Each match on a line is judged by itself, so a contract match excuses nothing beside it, and
# quoted names read as plain ones. A column without a table in front counts as one of `auth.users`
# when the line reads that table, so qualify the columns of other tables there. `created_at` and
# `updated_at`, which most tables have, count only with `auth.users` or its alias in front.
private_sql() {
  node -e '
const contract = new RegExp([
  String.raw`auth\.(users|_sqlx_migrations)\b`,
  String.raw`\bfrom +auth\.accounts_named *\(`,
  String.raw`\breferences +auth\.sessions *\( *id *\) +on +delete +cascade`,
  String.raw`\breferences +auth\.vaults *\( *user_id *\)`,
].join("|"), "gi");
const table = /\b(from|join|into|update|references|table) +(only +)?auth\.[a-z_]+/i;
const write = /\b(into|update|delete +from) +(only +)?auth\.users\b/i;
const reference = /\breferences +auth\.users( *\( *id *\)|(?! *\())/gi;
const own = ["username", "display_name", "role", "email", "email_verified_at", "disabled_at",
  "pending_since", "access_ended_at", "last_failed_login_at", "locked_until", "failed_login_count",
  "lockout_count", "failed_streak"];
const column = new RegExp(String.raw`(?:\b(\w+)\.)?\b(${own.join("|")}|created_at|updated_at)\b`, "gi");
// Whether the line reads a column of auth.users other than its id.
const reads = (line) => {
  const sql = line.replace(reference, " ");
  const users = [...sql.matchAll(/\bauth\.users\b(?: +(?:as +)?(\w+))?/gi)];
  const names = ["users", ...users.map((match) => match[1]?.toLowerCase())];
  return users.length > 0 && [...sql.matchAll(column)].some(([, table, name]) =>
    table ? names.includes(table.toLowerCase()) : own.includes(name.toLowerCase()));
};
for (const hit of require("node:fs").readFileSync(0, "utf8").split("\n").filter(Boolean)) {
  const sql = hit.replace(/^[^:]*:\d+:/, "").replace(/\\?"/g, "");
  if (write.test(sql) || reads(sql)
    || table.test(sql.replace(contract, " "))) console.log(hit);
}
'
}
tables=$(search -i 'auth(\\?")?\.' -- '*.sql' "${source[@]}" | private_sql | outside_tests)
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
  assignment='(AUTH_(SETUP_TOKEN|ENCRYPTION_KEY|OPAQUE_KEY|EMAIL_SECRET|MFA_KEY)(_PREVIOUS)?)(=|: +)["'"'"']?([^"'"'"'`[:space:]]+)'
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
