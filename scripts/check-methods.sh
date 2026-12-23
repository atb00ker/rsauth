#!/usr/bin/env bash
# Each sign-in method is a Cargo feature of the facade, and a build without one has none of its
# code. For each method this builds the facade (with the axum adapter and Postgres storage) with
# that method alone and checks that it compiles without warnings (no code left behind for a method
# that is not there) and that the dependency graph holds no crate of another method. Part of CI.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Crates that only some methods need, by method. A crate listed for one method must not appear in
# the build of a method that does not list it (`oidc`, `google`, `apple`, `okta`, and
# `auth0` share the ID token verifier).
declare -A crates=(
  [apple]="rsauth-oidc"
  [auth0]="rsauth-oidc"
  [email]=""
  [forward]=""
  [google]="rsauth-oidc"
  [microsoft]="rsauth-microsoft"
  [oidc]="rsauth-oidc"
  [okta]="rsauth-oidc"
  [passkey]="rsauth-webauthn"
  [password]="rsauth-opaque opaque-ke"
)

failed=0
for method in apple auth0 email forward google microsoft oidc okta passkey password; do
  features="axum,postgres,$method"
  cargo clippy --locked -p rsauth --no-default-features --features "$features" --quiet \
    -- -D warnings
  graph="$(cargo tree --locked -p rsauth --no-default-features --features "$features" \
    -e normal --prefix none --format '{p}')"
  for other in "${!crates[@]}"; do
    [ "$other" = "$method" ] && continue
    for crate in ${crates[$other]}; do
      case " ${crates[$method]} " in *" $crate "*) continue ;; esac
      if grep -q "^$crate v" <<< "$graph"; then
        echo "check-methods: $method alone pulls in $crate of $other" >&2
        failed=1
      fi
    done
  done
  echo "check-methods: $method builds alone"
done

exit "$failed"
