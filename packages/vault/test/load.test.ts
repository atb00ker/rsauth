// `loadVault` in a module instance of its own: a failed load must not block the next one.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { generateKeys, loadVault } from "@rsauth/vault";

test("a failed load can be tried again", async () => {
  await assert.rejects(loadVault(new Uint8Array([1, 2, 3])));
  await loadVault(readFileSync(new URL("../pkg/rsauth_vault_wasm_bg.wasm", import.meta.url)));
  assert.ok(generateKeys());
});
