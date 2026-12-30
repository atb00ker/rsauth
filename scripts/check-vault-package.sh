#!/usr/bin/env bash
# Installs @rsauth/vault into a scratch application the way the integration guide says (a checkout
# at a pinned commit, `make vault`, a `file:` dependency on packages/vault), type-checks a consumer
# file, then loads the WebAssembly module from the installed package and makes a key.
#
# It clones the committed HEAD of this repository: commit first. The build needs the wasm32 target
# and the wasm-bindgen CLI, and Node 22.15 or newer.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
commit="$(git -C "$root" rev-parse HEAD)"
tsc="$root/node_modules/.bin/tsc"

if ! git -C "$root" diff --quiet HEAD -- packages/vault crates; then
  echo "check-vault-package: uncommitted changes in packages/vault and crates are not part of this check"
fi

scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT

git clone -q --no-checkout "$root" "$scratch/rsauth"
git -C "$scratch/rsauth" checkout -q "$commit"
# Reuses this checkout's build output; a fresh clone would compile every dependency again.
CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$root/target}" make --no-print-directory -C "$scratch/rsauth" vault

app="$scratch/app"
mkdir -p "$app/src"

cat >"$app/package.json" <<'EOF'
{
  "name": "vault-consumer",
  "private": true,
  "type": "module",
  "dependencies": {
    "@rsauth/vault": "file:../rsauth/packages/vault"
  }
}
EOF

cat >"$app/tsconfig.json" <<'EOF'
{
  "compilerOptions": {
    "lib": ["DOM", "ES2022"],
    "target": "ES2022",
    "module": "ESNext",
    "moduleDetection": "force",
    "moduleResolution": "bundler",
    "noEmit": true,
    "skipLibCheck": true,
    "strict": true,
    "verbatimModuleSyntax": true,
    "allowImportingTsExtensions": true,
    "noUncheckedSideEffectImports": true,
    "noUnusedLocals": true,
    "noUnusedParameters": true,
    "noUncheckedIndexedAccess": true,
    "noPropertyAccessFromIndexSignature": true,
    "types": []
  },
  "include": ["src"]
}
EOF

cat >"$app/src/vault.ts" <<'EOF'
import { generateKeys, keyId, loadVault, type VaultSource } from "@rsauth/vault";

export async function makeKey(source: VaultSource): Promise<string> {
  await loadVault(source);
  return keyId(generateKeys());
}
EOF

# Bundlers compile the TypeScript of a dependency; Node does not strip types under node_modules.
cat >"$app/run.mjs" <<'EOF'
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { registerHooks, stripTypeScriptTypes } from "node:module";

registerHooks({
  load(url, context, nextLoad) {
    if (!url.endsWith(".ts")) {
      return nextLoad(url, context);
    }
    const source = stripTypeScriptTypes(readFileSync(new URL(url), "utf8"));
    return { format: "module", source, shortCircuit: true };
  },
});

const { makeKey } = await import("./src/vault.ts");
const module = "node_modules/@rsauth/vault/pkg/rsauth_vault_wasm_bg.wasm";
assert.ok(await makeKey(readFileSync(module)));
EOF

cd "$app"
pnpm install --silent
test -f node_modules/@rsauth/vault/pkg/rsauth_vault_wasm_bg.wasm
"$tsc" -p tsconfig.json
node --disable-warning=ExperimentalWarning run.mjs
echo "check-vault-package: @rsauth/vault at $commit installs from a checkout, loads and makes a key"
