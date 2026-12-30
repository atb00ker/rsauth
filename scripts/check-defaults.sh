#!/usr/bin/env bash
# The facade's default features pull in no HTTP, OpenAPI, or mail crate (functions first, ADR-003;
# the SMTP mailer is opt-in, ADR-013): an application that does not ask for the `axum` or `smtp`
# feature compiles none of them. The client side in WebAssembly needs no JavaScript runtime, so it
# also runs outside a web page. Needs the wasm32-unknown-unknown target. Part of `make check` and CI.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."

failed=0
for crate in axum http hyper tower utoipa utoipa-axum ts-rs lettre; do
  # `cargo tree -i` prints nothing when the crate is not in the graph.
  if [ -n "$(cargo tree -p rsauth -e normal -i "$crate" 2>/dev/null)" ]; then
    echo "check-defaults: rsauth's default features pull in $crate" >&2
    failed=1
  fi
done

if [ -n "$(cargo tree -p rsauth --no-default-features --features opaque,vault -e normal \
  --target wasm32-unknown-unknown -i wasm-bindgen 2>/dev/null)" ]; then
  echo "check-defaults: rsauth's WebAssembly client pulls in wasm-bindgen" >&2
  failed=1
fi

# Compile the vault client too: only there does the core take its own branches, such as ids without
# randomness. The OPAQUE client needs a source of randomness that only the application can pick.
cargo check --locked -p rsauth --no-default-features --features vault --target wasm32-unknown-unknown

if [ "$failed" -ne 0 ]; then
  exit 1
fi
echo "check-defaults: rsauth's default features pull in no HTTP, OpenAPI, or mail crate, and the WebAssembly client no wasm-bindgen"
