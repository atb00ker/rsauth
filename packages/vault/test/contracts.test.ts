// The package against `@rsauth/contracts`: what an application reads from the vault routes goes
// into the package as parsed, and what the package returns is a request body. `pnpm type-check`
// holds the pairs together.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { before, test } from "node:test";
import type {
  ApproveVaultTransferRequest,
  ChangeVaultRequest,
  CreateVaultRequest,
  RotateVaultRequest,
  SaveSharingRequest,
  SharingPublicKey,
  SharingResponse,
  VaultRetiredKeyResponse,
  VaultSlotRequest,
  VaultSlotResponse,
  VaultTransferOffer,
} from "@rsauth/contracts";
import { vaultBodySchema } from "@rsauth/contracts";
import {
  type approveTransfer,
  type Change,
  createVault,
  generateIdentity,
  generateKeys,
  loadVault,
  type NewVault,
  newRecoveryKey,
  newSlotId,
  open,
  type PublicKey,
  passwordSlot,
  type RetiredKey,
  type Rotation,
  recoverySlot,
  type SaveSharing,
  type Sharing,
  type Slot,
  type TransferRequest,
} from "@rsauth/vault";

// Answers the package reads.
export const reads: [
  (answer: VaultSlotResponse) => Slot,
  (answer: VaultRetiredKeyResponse) => RetiredKey,
  (answer: SharingResponse) => Sharing,
  (answer: SharingPublicKey) => PublicKey,
  (offer: VaultTransferOffer) => TransferRequest,
] = [(a) => a, (a) => a, (a) => a, (a) => a, (a) => a];

// Bodies the package makes.
export const sends: [
  (body: Slot) => VaultSlotRequest,
  (body: NewVault) => CreateVaultRequest,
  (body: Change) => ChangeVaultRequest,
  (body: Rotation) => RotateVaultRequest,
  (body: SaveSharing) => SaveSharingRequest,
  (body: ReturnType<typeof approveTransfer>) => ApproveVaultTransferRequest,
  (body: TransferRequest) => VaultTransferOffer,
] = [(b) => b, (b) => b, (b) => b, (b) => b, (b) => b, (b) => b, (b) => b];

before(async () => {
  const module = new URL("../pkg/rsauth_vault_wasm_bg.wasm", import.meta.url);
  await loadVault(readFileSync(module));
});

test("a parsed vault answer opens with the export key as OPAQUE returns it", () => {
  const keys = generateKeys();
  // `@serenity-kit/opaque` returns the 64 bytes as base64url without padding.
  const exportKey = Buffer.alloc(64, 0x5a).toString("base64url");
  const passwordId = newSlotId();
  const created = createVault(
    keys,
    generateIdentity("9b2b7c6e-2f55-4a53-9d0e-1f4f3f0a9a11"),
    [
      recoverySlot(keys, newSlotId(), "Recovery key", newRecoveryKey()),
      passwordSlot(keys, passwordId, "Password", exportKey),
    ],
    null,
    1
  );
  const at = "2026-01-01T00:00:00Z";
  const { data } = vaultBodySchema.parse({
    data: {
      ...created,
      slots: created.slots.map((slot) => ({ ...slot, stale: false, createdAt: at, updatedAt: at })),
      createdAt: at,
      updatedAt: at,
    },
  });
  assert.equal(open(data, passwordId, { kind: "password", exportKey }, null), keys);
});
