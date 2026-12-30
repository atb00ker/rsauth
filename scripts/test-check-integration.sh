#!/usr/bin/env bash
# Runs scripts/check-integration.sh on small applications: a clean one, and one for each row of the
# table in docs/integration-review.md. Nothing is built or fetched.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
check="$here/scripts/check-integration.sh"
pin=$(git -C "$here" rev-parse HEAD)
fixtures=$(mktemp -d)
trap 'rm -rf -- "$fixtures"' EXIT
repo=https://github.com/atb00ker/rsauth

# A new clean application in $app.
clean() {
  app="$fixtures/$1"
  mkdir -p "$app/src"
  git -C "$app" init -q
  manifest "rsauth = { git = \"$repo\", rev = \"$pin\" }"
  cat > "$app/src/main.rs" <<'RS'
fn main() {
    let auth = RsAuth::builder();
    auth.service().purge();
    serve(app.into_make_service_with_connect_info::<SocketAddr>());
    refuse("sample-token-the-server-refuses");
}
RS
  printf 'AUTH_SETUP_TOKEN=sample-token-the-server-refuses\n' > "$app/.env.example"
}
manifest() {
  printf '[package]\nname = "app"\nversion = "0.1.0"\nedition = "2024"\n\n[dependencies]\n%s\n' \
    "$1" > "$app/Cargo.toml"
}
# run <exit status> <text the output must have>
run() {
  local output status=0
  git -C "$app" add -A
  output=$(bash "$check" "$app" 2>&1) || status=$?
  if [ "$status" -ne "$1" ] || ! grep -qF -e "$2" <<<"$output"; then
    printf 'test-check-integration: %s: expected status %s and "%s", got status %s:\n%s\n' \
      "${app##*/}" "$1" "$2" "$status" "$output" >&2
    exit 1
  fi
}

clean clean
run 0 'nothing found that a search can prove'

clean dev-testing
printf '\n[dev-dependencies]\nrsauth = { git = "%s", rev = "%s", features = ["testing"] }\n' \
  "$repo" "$pin" >> "$app/Cargo.toml"
run 0 'nothing found that a search can prove'

clean unpinned
manifest "rsauth = { git = \"$repo\" }"
run 1 'FAIL    rsauth is not pinned by rev or tag'

clean unknown-rev
manifest "rsauth = { git = \"$repo\", rev = \"0000000000000000000000000000000000000000\" }"
run 1 'is not in this checkout'

clean inner-crate
manifest "rsauth = { git = \"$repo\", rev = \"$pin\" }
rsauth-core = { git = \"$repo\", rev = \"$pin\" }"
run 1 'FAIL    depends on an inner crate'

testing='FAIL    the testing feature is on outside dev-dependencies'
clean testing-inline
manifest "rsauth = { git = \"$repo\", rev = \"$pin\", features = [\"testing\"] }"
run 1 "$testing"

clean testing-lines
manifest "rsauth = { git = \"$repo\", rev = \"$pin\", features = [
  \"testing\",
] }"
run 1 "$testing"

clean testing-table
manifest "
[dependencies.rsauth]
git = \"$repo\"
rev = \"$pin\"
features = [\"testing\"]"
run 1 "$testing"

clean testing-workspace
manifest 'rsauth.workspace = true'
printf '\n[workspace]\n\n[workspace.dependencies]\nrsauth = { git = "%s", rev = "%s", features = ["testing"] }\n' \
  "$repo" "$pin" >> "$app/Cargo.toml"
run 1 "$testing"

clean testing-default-feature
manifest "rsauth = { git = \"$repo\", rev = \"$pin\" }

[features]
default = [\"fakes\"]
fakes = [\"rsauth/testing\"]"
run 1 "$testing"

clean sql-contract
cat > "$app/widgets.sql" <<'SQL'
CREATE TABLE widgets (owner_id uuid REFERENCES auth.users (id) ON DELETE CASCADE);
CREATE TABLE pushes (session_id uuid REFERENCES auth.sessions (id) ON DELETE CASCADE);
SELECT id FROM auth.accounts_named($1) WHERE is_active;
SELECT w.name FROM widgets w JOIN auth.users u ON u.id = w.owner_id;
SELECT id FROM "auth"."users" WHERE id = $1;
CREATE TABLE contacts (owner uuid REFERENCES auth.users (id), email text);
SELECT w.role, w.email FROM widget_members w JOIN auth.users u ON u.id = w.user_id;
SQL
run 0 'nothing found that a search can prove'

number=0
while IFS= read -r query; do
  number=$((number + 1))
  clean "sql-$number"
  printf '%s\n' "$query" > "$app/query.sql"
  run 1 'FAIL    SQL on RSAuth'
done <<'SQL'
SELECT token_hash FROM auth.sessions;
SELECT username, email, role FROM auth.users WHERE id = $1;
SELECT email FROM auth.users WHERE lower(email) = $1;
SELECT s.ip FROM auth.users u JOIN auth.sessions s ON s.user_id = u.id;
SELECT u.id FROM auth.users u WHERE u.role = 'administrator';
SELECT token_hash FROM "auth"."sessions";
UPDATE auth.users SET updated_at = now();
SELECT access_ended_at FROM auth.users WHERE id = $1;
SELECT w.email, u.created_at FROM widgets w JOIN auth.users AS u ON u.id = w.owner_id;
CREATE TABLE contacts (owner uuid REFERENCES auth.users (email));
SQL

clean sql-in-source
printf 'fn query() -> &str {\n    "SELECT token_hash FROM \\"auth\\".\\"sessions\\""\n}\n' > "$app/src/query.rs"
run 1 'FAIL    SQL on RSAuth'

clean no-purge
sed -i '/purge/d' "$app/src/main.rs"
run 1 'FAIL    nothing calls auth.service().purge()'

clean no-peer-address
sed -i '/connect_info/d' "$app/src/main.rs"
run 1 'FAIL    nothing passes the peer address on'

for name in AUTH_SETUP_TOKEN AUTH_OPAQUE_KEY; do
  clean "public-$name"
  printf '%s=a-value-that-no-code-names\n' "$name" > "$app/.env.example"
  run 1 "publishes a value for $name"
done

echo "test-check-integration: every case answered as expected"
