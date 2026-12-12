#!/usr/bin/env bash
# The release flavors of the example server hold one sign-in method each and nothing of the
# others: `microsoft` (Microsoft Entra ID only) and `oidc` (OpenID Connect only, for Authelia or
# another provider). For each flavor this checks the dependency graph (no crate of another method)
# and the built binary (its own code is in it, no function of another method is). Part of CI and of
# the release workflow.
#
#   bash scripts/check-flavors.sh            # debug builds
#   bash scripts/check-flavors.sh --release  # the release binaries, left in target/release
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

profile="debug"
build=(cargo build --locked -p example-server --bin example-server --no-default-features)
if [ "${1:-}" = "--release" ]; then
  profile="release"
  build+=(--release)
fi

# The code of each method, by the symbol paths of its functions: its core service, its routes,
# and its own adapter crate.
declare -A symbols=(
  [microsoft]="rsauth_core::services::microsoft:: rsauth_axum::routes::microsoft:: rsauth_microsoft::"
  [oidc]="rsauth_core::services::oidc:: rsauth_axum::routes::oidc:: rsauth_oidc::"
  [password]="rsauth_core::services::opaque:: rsauth_axum::routes::opaque:: rsauth_opaque::"
  [email]="rsauth_core::services::email:: rsauth_axum::routes::email::"
  [passkey]="rsauth_core::services::passkey:: rsauth_axum::routes::passkey::"
)
# Crates only some methods need.
declare -A crates=(
  [microsoft]="rsauth-microsoft"
  [oidc]="rsauth-oidc"
  [password]="rsauth-opaque opaque-ke"
  [email]=""
  [passkey]="rsauth-webauthn"
)

failed=0
fail() {
  echo "check-flavors: $1" >&2
  failed=1
}

for flavor in microsoft oidc; do
  graph="$(cargo tree --locked -p example-server --no-default-features --features "$flavor" \
    -e normal --prefix none --format '{p}')"
  "${build[@]}" --features "$flavor" --quiet
  binary="target/$profile/example-server-$flavor"
  cp "target/$profile/example-server" "$binary"
  # Demangled symbol names of the binary's functions (release builds keep the symbol table).
  names="$(nm -C "$binary" | grep -oE 'rsauth_[a-z]+::[a-z_:]+' | sort -u)"
  for method in "${!symbols[@]}"; do
    found=0
    for prefix in ${symbols[$method]}; do
      if grep -qF -- "$prefix" <<< "$names"; then
        found=1
        if [ "$method" != "$flavor" ]; then
          fail "$flavor: the binary has code of $method ($prefix)"
        fi
      fi
    done
    if [ "$method" = "$flavor" ] && [ "$found" -eq 0 ]; then
      fail "$flavor: the binary has no code of its own method"
    fi
    if [ "$method" != "$flavor" ]; then
      for crate in ${crates[$method]}; do
        if grep -q "^$crate v" <<< "$graph"; then
          fail "$flavor: the dependency graph has $crate of $method"
        fi
      done
    fi
  done
  echo "check-flavors: $binary holds $flavor sign-in only"
done

exit "$failed"
