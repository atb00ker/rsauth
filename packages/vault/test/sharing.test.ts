// Sharing between encrypted accounts (ADR-024): the WebAssembly build against the Rust crate's
// vectors (`crates/rsauth-vault/sharing-vectors.json`), and a group of two from start to end.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { before, describe, test } from "node:test";
import {
  acceptKey,
  changedMembers,
  changeGroup,
  createGroup,
  createVault,
  departedMembers,
  type Envelope,
  errorAccount,
  familiarity,
  forgetGroup,
  type GroupState,
  generateIdentity,
  generateKeys,
  groupKeys,
  type Identity,
  isVaultError,
  keyCode,
  keyId,
  loadVault,
  needsRenewal,
  newRecoveryKey,
  newSlotId,
  newTrust,
  openFor,
  openGroup,
  openSharing,
  openValue,
  publicKey,
  recoverySlot,
  replaceIdentity,
  rotate,
  type Seat,
  type Sharing,
  saveSharing,
  sealFor,
  sealValue,
  type Trust,
  uncompared,
} from "@rsauth/vault";

type Vectors = {
  account: string;
  code: string;
  keys: string;
  identity: string;
  sharing: Sharing;
  group: string;
  groupKeys: string;
  state: GroupState;
  nestedHeader: GroupState["headers"][number];
  record: { label: string; kind: string; id: string; json: string; envelope: Envelope };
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

function seat(who: Person, manager: boolean): Seat {
  return { account: who.account, key: publicKey(who.identity), manager };
}

before(async () => {
  await loadVault(readFileSync(new URL("packages/vault/pkg/rsauth_vault_wasm_bg.wasm", root)));
});

test("the vectors of the Rust crate open", () => {
  const { account, sharing } = vectors;
  const { identity, trust } = openSharing(sharing, vectors.keys, account, 1, "only_my_devices");
  assert.equal(identity, vectors.identity);
  assert.equal(newTrust().position, 0);
  assert.equal(trust.position, 0);
  assert.deepEqual(publicKey(identity), sharing.publicKey);
  assert.equal(keyCode(account, sharing.publicKey), vectors.code);
  const { group } = openGroup(identity, trust, vectors.group, vectors.state, "only_my_devices");
  assert.equal(group.keys, vectors.groupKeys);
  assert.equal(group.header.parent, undefined);
  assert.ok(group.header.members.every((member) => member.inherited === false));
  assert.throws(
    () =>
      openGroup(
        identity,
        trust,
        vectors.group,
        { ...vectors.state, headers: [vectors.nestedHeader] },
        "only_my_devices"
      ),
    (error) => isVaultError(error, "Invalid")
  );
  const { label, kind, id, json, envelope } = vectors.record;
  const old = groupKeys(group, envelope.kid);
  assert.deepEqual(openValue(old, label, kind, id, envelope), JSON.parse(json));
  const { box } = vectors;
  assert.deepEqual(
    openFor(identity, box.label, box.fields, bytes(box.sealed)),
    bytes(box.plaintext)
  );
});

describe("a group", () => {
  test("is shared, and closed to a removed member", () => {
    const ann = person();
    const bob = person();
    const id = newSlotId();
    const seats = [seat(ann, true), seat(bob, false)];
    assert.throws(
      () => createGroup(ann.identity, generateKeys(), ann.trust, "only_my_devices", id, seats),
      (error) => isVaultError(error, "Untrusted") && errorAccount(error) === bob.account
    );
    assert.equal(familiarity(ann.trust, bob.account, publicKey(bob.identity)), "new");
    ann.trust = acceptKey(ann.trust, bob.account, publicKey(bob.identity), true);
    assert.equal(familiarity(ann.trust, bob.account, publicKey(bob.identity)), "verified");
    const made = createGroup(ann.identity, generateKeys(), ann.trust, "only_my_devices", id, seats);

    const grant = made.change.grants.find((one) => one.account === bob.account);
    assert.ok(grant);
    const { header, signature } = made.change;
    const members = [ann, bob].map(({ account, identity }) => ({
      account,
      accepted: true,
      open: false,
      signing: publicKey(identity).signing,
    }));
    const state = { headers: [{ header, signature }], grant: grant.sealed, past: [], members };
    assert.throws(
      () =>
        openGroup(
          bob.identity,
          bob.trust,
          id,
          { headers: state.headers, past: [], members },
          "only_my_devices"
        ),
      (error) => isVaultError(error, "Unproven")
    );
    assert.throws(
      () => openGroup(bob.identity, bob.trust, id, state, "only_my_devices"),
      (error) => isVaultError(error, "Untrusted") && errorAccount(error) === ann.account
    );
    bob.trust = acceptKey(bob.trust, ann.account, publicKey(ann.identity), false);
    const opened = openGroup(bob.identity, bob.trust, id, state, "only_my_devices");
    assert.equal(opened.trust.groups[id]?.epoch, 1);
    const envelope = sealValue(made.group.keys, LABEL, "note", "1", { text: "milk" });
    assert.deepEqual(openValue(opened.group.keys, LABEL, "note", "1", envelope), { text: "milk" });

    const left = { ...made.group, members: [ann.account] };
    assert.deepEqual(departedMembers(left), [bob.account]);
    const after = changeGroup(left, ann.identity, generateKeys(), made.trust, "only_my_devices", [
      seat(ann, true),
    ]);
    assert.notEqual(keyId(after.group.keys), keyId(made.group.keys));
    assert.ok(after.change.wrap);
    const later = sealValue(after.group.keys, LABEL, "note", "2", { text: "bread" });
    assert.throws(
      () => openValue(opened.group.keys, LABEL, "note", "2", later),
      (error) => isVaultError(error, "OtherKey")
    );
    const before = groupKeys(after.group, envelope.kid);
    assert.deepEqual(openValue(before, LABEL, "note", "1", envelope), { text: "milk" });
    assert.equal(forgetGroup(after.trust, id).groups[id], undefined);
  });

  test("shows a member whose key changed", () => {
    const ann = person();
    const bob = person();
    ann.trust = acceptKey(ann.trust, bob.account, publicKey(bob.identity), true);
    const own = seat(ann, true);
    const made = createGroup(
      ann.identity,
      generateKeys(),
      ann.trust,
      "only_my_devices",
      newSlotId(),
      [own, seat(bob, false)]
    );
    assert.deepEqual(changedMembers(made.trust, made.group.header), []);
    const replaced = replaceIdentity(bob.trust, bob.identity);
    assert.equal(replaced.trust.earlier.length, 1);
    const key = publicKey(replaced.identity);
    assert.equal(familiarity(made.trust, bob.account, key), "changed");
    assert.throws(
      () =>
        changeGroup(made.group, ann.identity, generateKeys(), made.trust, "only_my_devices", [
          own,
          { ...seat(bob, false), key },
        ]),
      (error) => isVaultError(error, "KeyChanged") && errorAccount(error) === bob.account
    );
    const trust = acceptKey(made.trust, bob.account, key, true);
    assert.deepEqual(changedMembers(trust, made.group.header), [bob.account]);
  });
});

test("the sharing key and trust survive a round trip", () => {
  const ann = person();
  const keys = generateKeys();
  const { proof, ...sharing } = saveSharing(ann.identity, keys, ann.trust, 0);
  assert.ok(proof);
  const stored = { ...sharing, revision: 1 };
  assert.deepEqual(openSharing(stored, keys, ann.account, 0, "only_my_devices"), {
    identity: ann.identity,
    trust: ann.trust,
  });
  assert.throws(
    () => openSharing(stored, keys, ann.account, 2, "only_my_devices"),
    (error) => isVaultError(error, "Rollback")
  );
  assert.throws(
    () => openSharing(stored, generateKeys(), ann.account, 0, "only_my_devices"),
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
  const { rotation } = rotate(next, keys, created, [recovery(next)], 1, state, null);
  assert.equal(rotation.sharing.kid, keyId(next));
  assert.equal(rotation.sharing.revision, 1);
  assert.deepEqual(rotation.sharing.publicKey, publicKey(ann.identity));
});

test("while the server can open the account, nothing asks about keys", () => {
  const ann = person();
  const bob = person();
  const made = createGroup(ann.identity, generateKeys(), ann.trust, "server", newSlotId(), [
    seat(ann, true),
    seat(bob, false),
  ]);
  assert.equal(made.group.members.length, 2);
  assert.deepEqual(uncompared(made.trust), [bob.account]);
  assert.equal(needsRenewal(made.group, ann.identity), false);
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
