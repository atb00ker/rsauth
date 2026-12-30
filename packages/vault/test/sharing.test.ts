import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { before, test } from "node:test";
import {
  acceptKey,
  createVault,
  dismissNotice,
  familiarity,
  generateIdentity,
  generateKeys,
  type Identity,
  isVaultError,
  keyCode,
  keyId,
  keyNotices,
  loadVault,
  newRecoveryKey,
  newSlotId,
  newTrust,
  openFor,
  openSharing,
  publicKey,
  recoverySlot,
  replaceIdentity,
  rotate,
  type Sharing,
  saveSharing,
  sealFor,
  stopOnChange,
  type Trust,
  takeKey,
  uncompared,
} from "@rsauth/vault";

type Vectors = {
  account: string;
  code: string;
  keys: string;
  identity: string;
  sharing: Sharing;
  box: { label: string; fields: string[]; plaintext: string; sealed: string };
};

const root = new URL("../../../", import.meta.url);
const vectors: Vectors = JSON.parse(
  readFileSync(new URL("crates/rsauth-vault/sharing-vectors.json", root), "utf8")
);
const LABEL = "my-app/record/v1";

function bytes(base64url: string): Uint8Array {
  return Uint8Array.from(Buffer.from(base64url, "base64url"));
}

type Person = { account: string; identity: Identity; trust: Trust };

function person(): Person {
  const account = newSlotId();
  return { account, identity: generateIdentity(account), trust: newTrust() };
}

before(async () => {
  await loadVault(readFileSync(new URL("packages/vault/pkg/rsauth_vault_wasm_bg.wasm", root)));
});

test("the vectors of the Rust crate open", () => {
  const { account, sharing } = vectors;
  const { identity, trust } = openSharing(sharing, vectors.keys, account, 1, "end_to_end");
  assert.equal(identity, vectors.identity);
  assert.equal(newTrust().position, 0);
  assert.equal(trust.position, 0);
  assert.deepEqual(publicKey(identity), sharing.publicKey);
  assert.equal(keyCode(account, sharing.publicKey), vectors.code);
  const { box } = vectors;
  assert.deepEqual(
    openFor(identity, box.label, box.fields, bytes(box.sealed)),
    bytes(box.plaintext)
  );
});

test("a sharing key can be accepted, compared, and replaced", () => {
  const ann = person();
  const bob = person();
  const key = publicKey(bob.identity);
  assert.equal(familiarity(ann.trust, bob.account, key), "new");
  ann.trust = acceptKey(ann.trust, bob.account, key, false);
  assert.equal(familiarity(ann.trust, bob.account, key), "accepted");
  assert.deepEqual(uncompared(ann.trust), [bob.account]);
  ann.trust = acceptKey(ann.trust, bob.account, key, true);
  assert.equal(familiarity(ann.trust, bob.account, key), "verified");
  assert.deepEqual(uncompared(ann.trust), []);

  const replaced = replaceIdentity(bob.trust, bob.identity);
  const next = publicKey(replaced.identity);
  assert.equal(replaced.trust.earlier.length, 1);
  assert.equal(familiarity(ann.trust, bob.account, next), "changed");
  ann.trust = acceptKey(ann.trust, bob.account, next, true);
  assert.equal(familiarity(ann.trust, bob.account, next), "verified");
});

test("a changed key gives a notice, and the switch holds it back", () => {
  const ann = person();
  const bob = person();
  ann.trust = acceptKey(ann.trust, bob.account, publicKey(bob.identity), true);
  const next = publicKey(replaceIdentity(bob.trust, bob.identity).identity);

  const taken = takeKey(ann.trust, bob.account, next);
  assert.equal(taken.taken, true);
  assert.equal(familiarity(taken.trust, bob.account, next), "accepted");
  assert.deepEqual(keyNotices(taken.trust), [
    {
      account: bob.account,
      change: "not_confirmed",
      code: keyCode(bob.account, next),
      held: false,
    },
  ]);
  assert.deepEqual(keyNotices(dismissNotice(taken.trust, bob.account)), []);

  const held = takeKey(stopOnChange(ann.trust, true), bob.account, next);
  assert.equal(held.taken, false);
  assert.equal(familiarity(held.trust, bob.account, next), "changed");
  assert.equal(keyNotices(held.trust)[0]?.held, true);
  const compared = acceptKey(held.trust, bob.account, next, true);
  assert.deepEqual(keyNotices(compared), []);
});

test("the sharing key and trust survive a round trip", () => {
  const ann = person();
  const keys = generateKeys();
  const { proof, ...sharing } = saveSharing(ann.identity, keys, ann.trust, 0);
  assert.ok(proof);
  const stored = { ...sharing, revision: 1 };
  assert.deepEqual(openSharing(stored, keys, ann.account, 0, "end_to_end"), {
    identity: ann.identity,
    trust: ann.trust,
  });
  assert.throws(
    () => openSharing(stored, keys, ann.account, 2, "end_to_end"),
    (error) => isVaultError(error, "Rollback")
  );
  assert.throws(
    () => openSharing(stored, generateKeys(), ann.account, 0, "end_to_end"),
    (error) => isVaultError(error, "OtherKey")
  );
});

test("a rotation carries the sharing state under the new key", () => {
  const ann = person();
  const keys = generateKeys();
  const next = generateKeys();
  const recovery = (under: string) =>
    recoverySlot(under, newSlotId(), "Recovery key", newRecoveryKey());
  const created = createVault(keys, ann.identity, [recovery(keys)], null, 1);
  assert.equal(created.sharing.kid, keyId(keys));
  const state = { identity: ann.identity, trust: ann.trust, revision: 1 };
  const { rotation } = rotate({
    next,
    current: keys,
    header: created,
    slots: [recovery(next)],
    seen: 1,
    state,
    server: null,
  });
  assert.equal(rotation.sharing.kid, keyId(next));
  assert.equal(rotation.sharing.revision, 1);
  assert.deepEqual(rotation.sharing.publicKey, publicKey(ann.identity));
});

test("only the account opens what was sealed for it", () => {
  const ann = person();
  const sealed = sealFor(publicKey(ann.identity), ann.account, LABEL, ["1"], bytes("aGk"));
  assert.deepEqual(openFor(ann.identity, LABEL, ["1"], sealed), bytes("aGk"));
  assert.throws(
    () => openFor(person().identity, LABEL, ["1"], sealed),
    (error) => isVaultError(error, "Damaged")
  );
});
