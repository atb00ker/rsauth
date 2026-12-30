#!/usr/bin/env bash
# Runs scripts/check-integration.sh on the example server as an application of its own: its
# manifest and sources in a scratch checkout that pins this one. Nothing is built or fetched.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
pin=$(git -C "$here" rev-parse HEAD)
app=$(mktemp -d)
trap 'rm -rf -- "$app"' EXIT

mkdir "$app/examples"
cp -R "$here/examples/server" "$app/examples/server"
dependency="rsauth = { git = \"https://github.com/atb00ker/rsauth\", rev = \"$pin\" }"
sed -e 's|^members = .*|members = ["examples/server"]|' -e "s|^rsauth = .*|$dependency|" \
  "$here/Cargo.toml" > "$app/Cargo.toml"
git -C "$app" init -q
git -C "$app" add -A
bash "$here/scripts/check-integration.sh" "$app"
