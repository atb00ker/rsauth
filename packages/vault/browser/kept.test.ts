// `@rsauth/vault/kept` in Chromium: a small page over localhost, with the package's sources served
// as the browser reads them. `CHROMIUM_PATH` names the browser; without it, the installed Chrome.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server } from "node:http";
import { stripTypeScriptTypes } from "node:module";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { after, before, beforeEach, test } from "node:test";
import type * as Vault from "@rsauth/vault";
import type * as Kept from "@rsauth/vault/kept";
import { type BrowserContext, chromium, type Page } from "playwright-core";

type App = typeof Vault &
  typeof Kept & {
    kept: Kept.KeptKeys;
    ended: number;
    header(keys: string, epoch: number): Vault.Header;
  };
declare const app: App;

const PAGE = `<!doctype html>
<script type="importmap">
  {"imports":{"#failure":"/ts/failure.ts","#pkg/":"/pkg/","#vault":"/ts/index.ts","#webauthn":"/ts/webauthn.ts"}}
</script>
<script type="module">
  import * as vault from "/ts/index.ts";
  import * as kept from "/ts/kept.ts";
  await vault.loadVault();
  window.app = {
    ...vault,
    ...kept,
    ended: 0,
    // A header as the server stores it, with a slot only the person can open.
    header(keys, epoch) {
      const slot = vault.recoverySlot(keys, vault.newSlotId(), "Recovery", vault.newRecoveryKey());
      const made = vault.createVault(
        keys, vault.generateIdentity(vault.newSlotId()), [slot], undefined, epoch
      );
      const { kid, scheme, verifier, seal, slots } = made;
      return { kid, scheme, verifier, seal, slots, epoch };
    },
  };
</script>`;

/** Whether the pretend server still knows the session. */
let signedIn = true;
let server: Server;
let origin: string;
let profile: string;
let context: BrowserContext;

function source(folder: "ts" | "pkg", path: string): Buffer | string {
  const file = readFileSync(new URL(`../${folder}/${basename(path)}`, import.meta.url));
  return path.endsWith(".ts") ? stripTypeScriptTypes(file.toString()) : file;
}

async function launch(): Promise<BrowserContext> {
  const path = process.env["CHROMIUM_PATH"];
  return chromium.launchPersistentContext(
    profile,
    path === undefined ? { channel: "chrome" } : { executablePath: path }
  );
}

async function tab(): Promise<Page> {
  const page = await context.newPage();
  await page.goto(origin);
  await page.waitForFunction(() => "app" in globalThis);
  return page;
}

/** What the application does at each start and sign-in. */
function signIn(page: Page, account: string): Promise<string | null> {
  return page.evaluate(async (account) => {
    app.kept = await app.keepUnlocked(location.origin, account, () => {
      app.ended += 1;
    });
    return app.kept.load();
  }, account);
}

/** Signs `account` in and keeps a new key. */
async function unlocked(page: Page, account = "account-a"): Promise<string> {
  assert.equal(await signIn(page, account), null);
  return saveNewKey(page);
}

function saveNewKey(page: Page): Promise<string> {
  return page.evaluate(async () => {
    const keys = app.generateKeys();
    await app.kept.save(keys);
    return keys;
  });
}

/** Read the account's entry. */
function entry(page: Page, account = "account-a") {
  return page.evaluate(async (account) => {
    const database = await new Promise<IDBDatabase>((resolve) => {
      const request = indexedDB.open("rsauth-kept");
      request.onsuccess = () => resolve(request.result);
    });
    const found = await new Promise<{ sealed?: { key: CryptoKey; data: ArrayBuffer } } | undefined>(
      (resolve) => {
        const place = [location.origin, account];
        const request = database.transaction("kept").objectStore("kept").get(place);
        request.onsuccess = () => resolve(request.result);
      }
    );
    database.close();
    const key = found?.sealed?.key;
    return {
      exists: found !== undefined,
      sealed: found?.sealed !== undefined,
      extractable: key?.extractable,
      exported: key
        ? await crypto.subtle.exportKey("raw", key).then(
            () => true,
            () => false
          )
        : undefined,
      bytes: Array.from(new Uint8Array(found?.sealed?.data ?? new ArrayBuffer(0))),
    };
  }, account);
}

before(async () => {
  server = createServer((request, response) => {
    const path = request.url ?? "/";
    const [, folder] = path.split("/");
    if (path === "/session") {
      response.writeHead(signedIn ? 200 : 401).end();
    } else if (folder === "ts" || folder === "pkg") {
      const type = path.endsWith(".wasm") ? "application/wasm" : "text/javascript";
      response.writeHead(200, { "content-type": type }).end(source(folder, path));
    } else {
      response.writeHead(200, { "content-type": "text/html" }).end(PAGE);
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});

beforeEach(async () => {
  await context?.close();
  if (profile !== undefined) {
    await rm(profile, { recursive: true, force: true });
  }
  profile = await mkdtemp(join(tmpdir(), "rsauth-kept-"));
  context = await launch();
  signedIn = true;
});

after(async () => {
  await context?.close();
  await rm(profile, { recursive: true, force: true });
  server.close();
});

test("a reload stays unlocked, under a key that cannot be exported", async () => {
  const page = await tab();
  const keys = await unlocked(page);
  await page.reload();
  await page.waitForFunction(() => "app" in globalThis);
  assert.equal(await signIn(page, "account-a"), keys);
  const stored = await entry(page);
  assert.equal(stored.extractable, false);
  assert.equal(stored.exported, false);
  const text = new TextDecoder().decode(Uint8Array.from(stored.bytes));
  assert.ok(!text.includes(keys.split(".")[1] ?? keys));
});

test("a closed browser stays unlocked", async () => {
  const keys = await unlocked(await tab());
  await context.close();
  context = await launch();
  assert.equal(await signIn(await tab(), "account-a"), keys);
});

test("sign-out in another tab ends this one, which cannot store the key again", async () => {
  const first = await tab();
  const keys = await unlocked(first);
  const second = await tab();
  assert.equal(await signIn(second, "account-a"), keys);

  await first.evaluate(() => app.forgetKept(location.origin, "account-a"));
  await second.waitForFunction(() => app.ended === 1);
  await first.waitForFunction(() => app.ended === 1);
  assert.equal(await second.evaluate((keys) => app.kept.save(keys), keys), false);
  assert.equal(await second.evaluate(() => app.kept.load()), null);
  assert.equal((await entry(second)).exists, false);

  // Signing in again does not bring back what the old handle holds.
  assert.equal(await signIn(first, "account-a"), null);
  assert.equal(await second.evaluate((keys) => app.kept.save(keys), keys), false);
});

test("a session that ended elsewhere deletes the key at the next answer", async () => {
  const page = await tab();
  await unlocked(page);
  await context.close();
  context = await launch();
  signedIn = false;
  const next = await tab();
  await next.evaluate(async () => {
    if ((await fetch("/session")).status === 401) {
      await app.forgetKept(location.origin, "account-a");
    }
  });
  assert.equal((await entry(next)).exists, false);
  assert.equal(await signIn(next, "account-a"), null);
});

test("two accounts stay unlocked on one server and sign out independently", async () => {
  const first = await tab();
  const a = await unlocked(first);
  const second = await tab();
  const b = await unlocked(second, "account-b");
  assert.equal(await first.evaluate(() => app.kept.load()), a);
  await second.reload();
  await second.waitForFunction(() => "app" in globalThis);
  assert.equal(await signIn(second, "account-b"), b);
  assert.equal(await first.evaluate(() => app.ended), 0);

  const another = await tab();
  assert.equal(await signIn(another, "account-a"), a);
  await another.evaluate(() => app.forgetKept(location.origin, "account-a"));
  await first.waitForFunction(() => app.ended === 1);
  assert.equal((await entry(second)).exists, false);
  assert.equal(await first.evaluate((keys) => app.kept.save(keys), a), false);
  assert.equal(await second.evaluate(() => app.kept.load()), b);
  assert.equal(await second.evaluate(() => app.ended), 0);
  assert.equal((await entry(second, "account-b")).sealed, true);

  await context.close();
  context = await launch();
  const again = await tab();
  const fresh = await unlocked(again);
  const remaining = await tab();
  assert.equal(await signIn(remaining, "account-b"), b);
  await remaining.evaluate(() => app.forgetKept(location.origin, "account-b"));
  await remaining.waitForFunction(() => app.ended === 1);
  assert.equal((await entry(again, "account-b")).exists, false);
  assert.equal(await again.evaluate(() => app.kept.load()), fresh);
  assert.equal(await again.evaluate(() => app.ended), 0);
});

test("a key is kept once the vault takes it, and deleted once it is replaced", async () => {
  const page = await tab();
  await signIn(page, "account-a");
  const answers = await page.evaluate(async () => {
    const keys = app.generateKeys();
    const header = app.header(keys, 1);
    const ready = await app.kept.standing(null, header, [], keys);
    const memory = ready.standing === "ready" ? ready.memory : null;
    const again = await app.kept.standing(memory, header, []);
    const replaced = app.header(app.generateKeys(), 2);
    const open = await app.kept.standing(null, replaced, []);
    return {
      ready: ready.standing === "ready" && ready.keys === keys,
      again: again.standing === "ready" && again.keys === keys,
      open: open.standing,
      left: await app.kept.load(),
    };
  });
  assert.deepEqual(answers, { ready: true, again: true, open: "locked", left: null });
  assert.equal((await entry(page)).sealed, false);
});

test("a key that the person started over from is deleted", async () => {
  const page = await tab();
  await unlocked(page);
  const answers = await page.evaluate(async () => {
    const keys = (await app.kept.load()) ?? "";
    const retired = [{ kid: app.keyId(keys), epoch: 1 }];
    const name = await app.kept.standing(null, null, retired).then(
      () => "",
      (error: Error) => error.name
    );
    return { name, left: await app.kept.load() };
  });
  assert.deepEqual(answers, { name: "StartedOver", left: null });
});

test("a tab that still holds a replaced key cannot keep it again", async () => {
  const first = await tab();
  const old = await unlocked(first);
  const second = await tab();
  assert.equal(await signIn(second, "account-a"), old);
  const fresh = await saveNewKey(first);
  assert.equal(await second.evaluate((old) => app.kept.save(old), old), false);
  assert.equal(await second.evaluate(() => app.kept.load()), fresh);
  await first.evaluate(() => app.kept.drop());
  assert.equal(await second.evaluate((old) => app.kept.save(old), old), false);
  assert.equal(await second.evaluate(() => app.kept.load()), null);
});

test("each server has its own entry", async () => {
  const page = await tab();
  const keys = await unlocked(page);
  const left = await page.evaluate(async () => {
    const other = await app.keepUnlocked("https://other.example/", "account-a");
    await other.save(app.generateKeys());
    await app.forgetKept("HTTPS://other.example", "account-a");
    return [await other.load(), await app.kept.load()];
  });
  assert.deepEqual(left, [null, keys]);
});

test("a transferred key stays unlocked with its checked epoch", async () => {
  const page = await tab();
  const account = "0195a2b4-7c1d-7e3f-8a9b-00000000000a";
  assert.equal(await signIn(page, account), null);
  const result = await page.evaluate(async (account) => {
    const keys = app.generateKeys();
    const header = app.header(keys, 42);
    const current = app.standing(keys, null, header, []);
    if (current.standing !== "ready") {
      throw new Error("Expected an unlocked device.");
    }
    const local = { origin: location.origin, account, header, memory: null, retired: [] };
    const transfer = new app.VaultTransfer(local);
    try {
      const offer = transfer.request();
      const approval = app.approveTransfer(
        { ...local, memory: current.memory },
        keys,
        offer,
        transfer.qr()
      );
      const opened = transfer.finish(local, approval.sealed);
      const state = await app.kept.standing(opened.memory, header, [], opened.keys);
      return {
        ready: state.standing,
        epoch: opened.memory.epoch,
        saved: (await app.kept.load()) === keys,
      };
    } finally {
      transfer.free();
    }
  }, account);
  assert.deepEqual(result, { ready: "ready", epoch: 42, saved: true });
  await page.reload();
  await page.waitForFunction(() => "app" in globalThis);
  assert.ok(await signIn(page, account));
});

test("a tab with an old header keeps the newer key that another tab stored", async () => {
  const first = await tab();
  await signIn(first, "account-a");
  const second = await tab();
  await signIn(second, "account-a");
  const header = await first.evaluate(async () => {
    const keys = app.generateKeys();
    const header = app.header(keys, 1);
    await app.kept.standing(null, header, [], keys);
    return header;
  });
  // The second tab read the header; meanwhile the key is replaced and kept.
  const fresh = await saveNewKey(first);
  const answer = await second.evaluate(
    async (header) => (await app.kept.standing(null, header, [])).standing,
    header
  );
  assert.equal(answer, "locked");
  assert.equal(await first.evaluate(() => app.kept.load()), fresh);
});

test("a header older than the kept key deletes nothing in a browser that never kept its key", async () => {
  const page = await tab();
  await signIn(page, "account-a");
  const left = await page.evaluate(async () => {
    const header = app.header(app.generateKeys(), 1);
    const fresh = app.generateKeys();
    await app.kept.standing(null, app.header(fresh, 2), [], fresh);
    await app.kept.standing(null, header, []);
    return (await app.kept.load()) === fresh;
  });
  assert.equal(left, true);
});

test("a replaced key held by a tab does not delete the kept one", async () => {
  const page = await tab();
  await signIn(page, "account-a");
  const left = await page.evaluate(async () => {
    const old = app.generateKeys();
    const fresh = app.generateKeys();
    const header = app.header(fresh, 2);
    await app.kept.standing(null, header, [], fresh);
    await app.kept.standing(null, header, [], old);
    return (await app.kept.load()) === fresh;
  });
  assert.equal(left, true);
});

test("a tab with an old header replaces no newer key", async () => {
  const page = await tab();
  await signIn(page, "account-a");
  const answer = await page.evaluate(async () => {
    const old = app.generateKeys();
    const oldHeader = app.header(old, 1);
    const fresh = app.generateKeys();
    await app.kept.standing(null, app.header(fresh, 2), [], fresh);
    const { standing } = await app.kept.standing(null, oldHeader, [], old);
    return { standing, newer: (await app.kept.load()) === fresh };
  });
  assert.deepEqual(answer, { standing: "ready", newer: true });
});
