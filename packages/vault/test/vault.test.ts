// Checks the WebAssembly build against the Rust crate's test vectors
// (`crates/rsauth-vault/vectors.json`) and round-trips every operation. Run `pnpm build` first;
// Node strips the types.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { before, describe, test } from "node:test";
import {
  approveTransfer,
  change,
  check,
  createVault,
  DeviceKey,
  decrypt,
  deposit,
  type Envelope,
  enableEndToEnd,
  encrypt,
  FILE_CHUNK_BYTES,
  type FileSource,
  findPasswordSlot,
  generateIdentity,
  generateKeys,
  type Header,
  isVaultError,
  keyId,
  loadVault,
  type Memory,
  memoryPlace,
  newRecoveryKey,
  newSlotId,
  newTrust,
  open,
  openFile,
  openRetired,
  openValue,
  passphraseSlot,
  passwordSlot,
  type RetiredKey,
  recoverySlot,
  repair,
  rotate,
  sealedSize,
  sealFile,
  sealValue,
  standing,
  transferRequestId,
  VaultTransfer,
} from "@rsauth/vault";
import { FileSealer } from "#pkg/rsauth_vault_wasm.js";

type Vectors = {
  dataKey: string;
  kid: string;
  passphrase: string;
  recoveryKey: string;
  verifier: string;
  header: Header;
  envelope: {
    label: string;
    fields: string[];
    sealed: string;
    plaintext: string;
  };
  record: { label: string; kind: string; id: string; json: string; envelope: Envelope };
  file: { label: string; id: string; plaintext: string; sealed: string };
  replaced: { keys: string; header: Header; retired: RetiredKey };
  server: { account: string; publicKey: string };
};

const ACCOUNT = "0195a2b4-7c1d-7e3f-8a9b-00000000000a";

/** The sharing state of a new account, for `rotate` and `enableEndToEnd`. */
function state(revision = 1) {
  return { identity: generateIdentity(ACCOUNT), trust: newTrust(), revision };
}

/** `createVault` for an account only its devices open. */
function closedVault(keys: string, slots: ReturnType<typeof recoverySlot>[], epoch = 1) {
  return createVault(keys, generateIdentity(ACCOUNT), slots, null, epoch);
}

const root = new URL("../../../", import.meta.url);
const vectors: Vectors = JSON.parse(
  readFileSync(new URL("crates/rsauth-vault/vectors.json", root), "utf8")
);

function bytes(base64url: string): Uint8Array {
  return Uint8Array.from(Buffer.from(base64url, "base64url"));
}

before(async () => {
  await loadVault(readFileSync(new URL("packages/vault/pkg/rsauth_vault_wasm_bg.wasm", root)));
});

describe("the test vectors", () => {
  const keys = () => `${vectors.kid}.${vectors.dataKey}`;
  const slot = (kind: string) => {
    const found = vectors.header.slots.find((candidate) => candidate.kind === kind);
    assert.ok(found, kind);
    return found.id;
  };

  test("the header unlocks with the passphrase and the recovery key", () => {
    const passphrase = open(
      vectors.header,
      slot("passphrase"),
      { kind: "passphrase", passphrase: vectors.passphrase },
      null
    );
    assert.equal(passphrase, keys());
    const recovery = open(
      vectors.header,
      slot("recovery_key"),
      { kind: "recovery_key", recovery: vectors.recoveryKey },
      vectors.header.epoch
    );
    assert.equal(recovery, keys());
    check(keys(), vectors.header, vectors.header.epoch);
  });

  test("a wrong secret, a typo, a changed header and a rollback fail by name", () => {
    assert.throws(
      () =>
        open(
          vectors.header,
          slot("passphrase"),
          { kind: "passphrase", passphrase: "not the passphrase at all" },
          null
        ),
      (error) => isVaultError(error, "WrongSecret")
    );
    const typo = `${vectors.recoveryKey.slice(0, -1)}${vectors.recoveryKey.endsWith("0") ? "1" : "0"}`;
    assert.throws(
      () =>
        open(vectors.header, slot("recovery_key"), { kind: "recovery_key", recovery: typo }, null),
      (error) => isVaultError(error, "RecoveryTypo")
    );
    const changed = {
      ...vectors.header,
      slots: vectors.header.slots.map((item) => ({ ...item, label: "Changed" })),
    };
    assert.throws(
      () => check(keys(), changed, 0),
      (error) => isVaultError(error, "Seal")
    );
    assert.throws(
      () => check(keys(), vectors.header, vectors.header.epoch + 1),
      (error) => isVaultError(error, "Rollback")
    );
    assert.throws(
      () =>
        open(
          vectors.header,
          slot("recovery_key"),
          { kind: "recovery_key", recovery: vectors.recoveryKey },
          vectors.header.epoch + 1
        ),
      (error) => isVaultError(error, "Rollback")
    );
    for (const seen of [Number.NaN, -1, 1.5]) {
      assert.throws(
        () => check(keys(), vectors.header, seen),
        (error) => isVaultError(error, "Invalid")
      );
    }
  });

  test("the envelope opens", () => {
    const { envelope } = vectors;
    const sealed = bytes(envelope.sealed);
    const plain = decrypt(keys(), envelope.label, envelope.fields, sealed);
    assert.equal(new TextDecoder().decode(plain), envelope.plaintext);
    // The first byte is the algorithm id: another one is refused.
    assert.equal(sealed[0], 1);
    const other = Uint8Array.from(sealed);
    other[0] = 2;
    assert.throws(
      () => decrypt(keys(), envelope.label, envelope.fields, other),
      (error) => isVaultError(error, "UnknownAlgorithm")
    );
  });

  test("the record, the file, and the retired keys open", async () => {
    const { record, file, replaced } = vectors;
    const value = openValue(keys(), record.label, record.kind, record.id, record.envelope);
    assert.deepEqual(value, JSON.parse(record.json));
    const sealed = bytes(file.sealed);
    const source: FileSource = (start, end) => Promise.resolve(sealed.slice(start, end));
    const opened = await openFile(keys(), file.label, file.id, source, sealed.length);
    assert.deepEqual(opened, bytes(file.plaintext));
    assert.deepEqual(standing(keys(), null, replaced.header, [replaced.retired]), {
      standing: "locked",
    });
    assert.equal(openRetired(replaced.keys, replaced.retired), keys());
  });

  test("a header of an unknown scheme is refused", () => {
    assert.equal(vectors.header.scheme, "rsauth/v1");
    const header = { ...vectors.header, scheme: "rsauth/v2" };
    assert.throws(
      () => check(keys(), header, vectors.header.epoch),
      (error) => isVaultError(error, "UnknownVaultScheme")
    );
  });
});

describe("a vault's life", () => {
  test("a vault created again is sealed for its start epoch", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const id = newSlotId();
    const created = closedVault(keys, [recoverySlot(keys, id, "Recovery key", recovery)], 5);
    assert.equal(created.epoch, 5);
    const header: Header = { ...created, epoch: 5 };
    assert.equal(open(header, id, { kind: "recovery_key", recovery }, 4), keys);
    // Read as epoch 1 (a server that ignored the start epoch), the seal does not match.
    assert.throws(
      () => open({ ...created, epoch: 1 }, id, { kind: "recovery_key", recovery }, null),
      (error) => isVaultError(error, "Seal")
    );
    for (const bad of [0, -1, 1.5, Number.NaN]) {
      assert.throws(() => closedVault(keys, [recoverySlot(keys, id, "R", recovery)], bad));
    }
  });

  test("create, change, rotate and encrypt", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const recoveryId = newSlotId();
    const created = closedVault(keys, [recoverySlot(keys, recoveryId, "Recovery key", recovery)]);
    assert.equal(created.sharing.kid, keyId(keys));
    assert.equal(created.sharing.revision, 0);
    assert.equal(created.serverKey, undefined);
    assert.equal(created.kid, keyId(keys));
    assert.equal(created.scheme, "rsauth/v1");
    assert.equal(created.epoch, 1);
    const header: Header = created;
    assert.equal(open(header, recoveryId, { kind: "recovery_key", recovery }, null), keys);

    const second = recoverySlot(keys, newSlotId(), "Second", newRecoveryKey());
    const edited = change(keys, header, { insert: [second] }, 1);
    assert.throws(
      () => change(keys, header, { insert: [second] }, 2),
      (error) => isVaultError(error, "Rollback")
    );
    assert.equal(edited.change.epoch, 1);
    assert.equal(edited.header.epoch, 2);
    check(keys, edited.header, 2);

    const next = generateKeys();
    const rotated = rotate({
      next,
      current: keys,
      header: edited.header,
      slots: [recoverySlot(next, newSlotId(), "Recovery key", newRecoveryKey())],
      seen: 2,
      state: state(),
      server: null,
    });
    assert.equal(rotated.rotation.sharing.kid, keyId(next));
    assert.equal(rotated.rotation.serverKey, undefined);
    assert.equal(rotated.rotation.kid, keyId(next));
    assert.equal(rotated.rotation.scheme, "rsauth/v1");
    assert.equal(rotated.rotation.epoch, 2);
    assert.equal(rotated.header.epoch, 3);
    assert.equal(rotated.header.seal, rotated.rotation.seal);
    check(next, rotated.header, 2);

    const message = new TextEncoder().encode("a widget");
    const sealed = encrypt(keys, "my-app/widget/v1", ["w1"], message);
    assert.deepEqual(decrypt(keys, "my-app/widget/v1", ["w1"], sealed), message);
    assert.throws(
      () => decrypt(keys, "my-app/widget/v1", ["w2"], sealed),
      (error) => isVaultError(error, "Damaged")
    );
  });

  test("short passphrases are refused", () => {
    assert.throws(
      () => passphraseSlot(generateKeys(), newSlotId(), "Passphrase", "short"),
      (error) => isVaultError(error, "WeakPassphrase")
    );
  });

  test("a password slot opens with its export key and goes stale with a new password", () => {
    const keys = generateKeys();
    const recovery = newRecoveryKey();
    const oldExport = Buffer.alloc(64, 0x11).toString("base64url");
    const newExport = Buffer.alloc(64, 0x12).toString("base64url");
    const recoveryId = newSlotId();
    const passwordId = newSlotId();
    assert.throws(
      () => closedVault(keys, [passwordSlot(keys, passwordId, "Password", oldExport)]),
      (error) => isVaultError(error, "Invalid")
    );
    const created = closedVault(keys, [
      recoverySlot(keys, recoveryId, "Recovery key", recovery),
      passwordSlot(keys, passwordId, "Password", oldExport),
    ]);
    const header: Header = { ...created, epoch: 1 };
    const slot = findPasswordSlot(header);
    assert.equal(slot?.id, passwordId);
    assert.equal(open(header, passwordId, { kind: "password", exportKey: oldExport }, 1), keys);
    assert.throws(
      () => open(header, passwordId, { kind: "password", exportKey: newExport }, 1),
      (error) => isVaultError(error, "StalePassword")
    );
    // The server's stale hint is read, not sealed.
    const hinted: Header = {
      ...header,
      slots: header.slots.map((item) => (item.id === passwordId ? { ...item, stale: true } : item)),
    };
    check(keys, hinted, 1);

    const rewrapped = passwordSlot(keys, passwordId, "Password", newExport);
    const edited = change(keys, header, { replace: [rewrapped] }, 1);
    assert.equal(
      open(edited.header, passwordId, { kind: "password", exportKey: newExport }, 2),
      keys
    );
  });
});

describe("records and files", () => {
  const label = "my-app/record/v1";

  test("a value opens as the record it was sealed as", () => {
    const keys = generateKeys();
    const value = { title: "Café", done: false };
    const envelope = sealValue(keys, label, "widgets", "1", value);
    assert.equal(envelope.kid, keyId(keys));
    assert.deepEqual(openValue(keys, label, "widgets", "1", envelope), value);
    assert.throws(
      () => openValue(keys, label, "widgets", "2", envelope),
      (error) => isVaultError(error, "Damaged")
    );
    assert.throws(
      () => openValue(generateKeys(), label, "widgets", "1", envelope),
      (error) => isVaultError(error, "OtherKey")
    );
    assert.throws(
      () => sealValue(keys, label, "widgets", "1", undefined),
      (error) => isVaultError(error, "Invalid")
    );
  });

  test("a file opens whole and in part", async () => {
    const keys = generateKeys();
    for (const size of [0, 1, FILE_CHUNK_BYTES, 2 * FILE_CHUNK_BYTES + 7]) {
      const plain = Uint8Array.from({ length: size }, (_, index) => index % 251);
      const stream = sealFile(keys, "my-app/file/v1", "1", new Blob([plain]));
      const sealed = new Uint8Array(await new Response(stream).arrayBuffer());
      assert.equal(sealed.length, sealedSize(size));
      const read: number[] = [];
      const source: FileSource = (start, end) => {
        read.push(start);
        return Promise.resolve(sealed.slice(start, end));
      };
      const part = (start?: number, end?: number) =>
        openFile(keys, "my-app/file/v1", "1", source, sealed.length, start, end);
      assert.deepEqual(await part(), plain);
      const middle: [number, number] = [FILE_CHUNK_BYTES - 3, FILE_CHUNK_BYTES + 4];
      assert.deepEqual(await part(...middle), plain.slice(...middle));
      read.length = 0;
      assert.deepEqual(await part(2, 5), plain.slice(2, 5));
      assert.equal(read.length, 2, "the header and one chunk");
      const cut: FileSource = (start, end) => Promise.resolve(sealed.slice(start, end - 1));
      await assert.rejects(openFile(keys, "my-app/file/v1", "1", cut, sealed.length - 1), (error) =>
        isVaultError(error, "Damaged")
      );
    }
  });

  test("a file that fails while it is read frees the sealer", async (context) => {
    const free = context.mock.method(FileSealer.prototype, "free");
    const file = new Blob(["plain"]);
    file.slice = () => {
      throw new Error("the file is gone");
    };
    const stream = sealFile(generateKeys(), "my-app/file/v1", "1", file);
    await assert.rejects(new Response(stream).arrayBuffer(), /the file is gone/);
    assert.equal(free.mock.callCount(), 1);
  });

  test("a file with its own key survives a new group key", async () => {
    const previousGroup = generateKeys();
    const currentGroup = generateKeys();
    const fileKeys = generateKeys();
    const recordLabel = "my-app/record/v1";
    const fileLabel = "my-app/file/v1";
    const fileId = "attachment-1";
    const plain = new TextEncoder().encode("The file stays where it was uploaded.");
    const body = sealFile(fileKeys, fileLabel, fileId, new Blob([plain]));
    const sealed = new Uint8Array(await new Response(body).arrayBuffer());
    const record = { name: "note.txt", size: plain.length, key: fileKeys };
    const previous = sealValue(previousGroup, recordLabel, "attachments", fileId, record);
    const opened = openValue(previousGroup, recordLabel, "attachments", fileId, previous);
    const current = sealValue(currentGroup, recordLabel, "attachments", fileId, opened);

    assert.throws(
      () => openValue(previousGroup, recordLabel, "attachments", fileId, current),
      (error) => isVaultError(error, "OtherKey")
    );
    const reopened = openValue(currentGroup, recordLabel, "attachments", fileId, current);
    assert.deepEqual(reopened, record);
    assert.ok(
      reopened &&
        typeof reopened === "object" &&
        "key" in reopened &&
        typeof reopened.key === "string"
    );
    const source: FileSource = (start, end) => Promise.resolve(sealed.slice(start, end));
    const openedFile = await openFile(reopened.key, fileLabel, fileId, source, sealed.length);
    assert.deepEqual(openedFile, plain);
  });

  test("a device follows the server until it saw the account closed to it", () => {
    const keys = generateKeys();
    const slots = (owner: string) => [
      recoverySlot(owner, newSlotId(), "Recovery key", newRecoveryKey()),
    ];
    const { publicKey: server, account } = vectors.server;
    const created = createVault(keys, generateIdentity(account), [], server, 1);
    assert.ok(created.serverKey);
    const open: Header = created;
    assert.deepEqual(standing(null, null, null, []), { standing: "create" });
    assert.deepEqual(standing(null, null, open, []), { standing: "ask_server" });
    const ready = standing(keys, null, open, []);
    assert.equal(ready.standing, "ready");
    const memory: Memory = ready.standing === "ready" ? ready.memory : null;
    assert.equal(memory?.access, "server");
    assert.equal(repair(keys, open, server, account).proof.length > 0, true);
    assert.ok(deposit(keys, server, account));

    // The switch: new keys, the server slot goes, and the device remembers it.
    const next = generateKeys();
    const closing = enableEndToEnd({
      next,
      current: keys,
      header: open,
      slots: slots(next),
      seen: 1,
      state: state(),
    });
    assert.equal(closing.rotation.serverKey, undefined);
    assert.deepEqual(closing.rotation.own, []);
    assert.ok(closing.header.slots.every((slot) => slot.kind !== "server"));
    assert.notDeepEqual(closing.identity, undefined);
    const retired: RetiredKey[] = [
      {
        kid: keyId(keys),
        epoch: closing.rotation.epoch,
        nextKid: closing.rotation.kid,
        seal: closing.rotation.retiredSeal,
        wrap: closing.rotation.retiredWrap,
      },
    ];
    const closed = standing(next, memory, closing.header, retired);
    assert.equal(closed.standing, "ready");
    const seen: Memory = closed.standing === "ready" ? closed.memory : null;
    assert.equal(seen?.access, "end_to_end");

    // A server that lies: its old header, no vault, its own slot for a new device.
    assert.throws(
      () => standing(keys, seen, open, retired),
      (error) => isVaultError(error, "Rollback")
    );
    assert.throws(
      () => standing(next, seen, null, retired),
      (error) => isVaultError(error, "Unproven")
    );
    const device = new DeviceKey();
    assert.ok(device.publicKey().length > 1600);
    assert.throws(
      () => device.open(seen, open, account, "AAAA"),
      (error) => isVaultError(error, "EndToEnd")
    );
    device.free();

    // Starting over ends the key, and every device says so.
    const ended: RetiredKey[] = [...retired, { kid: keyId(next), epoch: closing.header.epoch }];
    assert.throws(
      () => standing(next, seen, null, ended),
      (error) => isVaultError(error, "StartedOver")
    );
    assert.equal(
      memoryPlace("https://Auth.example/", " Ann "),
      memoryPlace("https://auth.example", "ann")
    );
  });

  test("a device takes a replaced key only with proof", () => {
    const keys = generateKeys();
    const slots = (owner: string) => [
      recoverySlot(owner, newSlotId(), "Recovery key", newRecoveryKey()),
    ];
    const header: Header = closedVault(keys, slots(keys));
    assert.deepEqual(standing(null, null, header, []), { standing: "locked" });
    const unproven = (error: unknown) => isVaultError(error, "Unproven");
    const ready = standing(keys, null, header, []);
    const memory: Memory = ready.standing === "ready" ? ready.memory : null;
    assert.equal(memory?.access, "end_to_end");
    assert.throws(() => standing(keys, memory, null, []), unproven);

    const next = generateKeys();
    const { rotation, header: later } = rotate({
      next,
      current: keys,
      header,
      slots: slots(next),
      seen: 1,
      state: state(),
      server: null,
    });
    const replaced: RetiredKey = {
      kid: keyId(keys),
      epoch: rotation.epoch,
      nextKid: rotation.kid,
      seal: rotation.retiredSeal,
      wrap: rotation.retiredWrap,
    };
    assert.deepEqual(standing(keys, memory, later, [replaced]), { standing: "locked" });
    assert.throws(() => standing(keys, memory, null, [replaced]), unproven);
    assert.equal(openRetired(next, replaced), keys);
    assert.throws(
      () => openRetired(keys, replaced),
      (error) => isVaultError(error, "OtherKey")
    );
  });
});

test("the open device confirms a transfer into a new account session", () => {
  const keys = generateKeys();
  const slot = recoverySlot(keys, newSlotId(), "Recovery", newRecoveryKey());
  const header = closedVault(keys, [slot], 42);
  const local = {
    origin: "https://vault.example",
    account: ACCOUNT,
    memory: null,
    header,
    retired: [],
  };
  const state = standing(keys, null, header, []);
  assert.equal(state.standing, "ready");
  const openDevice = { ...local, memory: state.memory };
  const transfer = new VaultTransfer(local);
  try {
    const offer = transfer.request();
    assert.equal(offer.requestId, transferRequestId(transfer.qr()));
    assert.equal(offer.epoch, 42);
    assert.throws(
      () => approveTransfer(openDevice, keys, offer, ""),
      (error) => isVaultError(error, "Invalid")
    );
    const approval = approveTransfer(openDevice, keys, offer, transfer.qr());
    assert.equal(approval.requestId, offer.requestId);
    assert.equal(approval.proof, header.sharing.proof);
    const opened = transfer.finish(local, approval.sealed);
    assert.equal(opened.keys, keys);
    assert.deepEqual(opened.memory, state.memory);
    assert.throws(
      () => transfer.finish(local, approval.sealed),
      (error) => isVaultError(error, "Invalid")
    );
  } finally {
    transfer.free();
  }
});
