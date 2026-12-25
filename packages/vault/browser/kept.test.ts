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
<script type="importmap">{"imports":{"#vault":"/ts/index.ts","#pkg/":"/pkg/"}}</script>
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
  await signIn(page, account);
  return page.evaluate(async () => {
    const keys = app.generateKeys();
    await app.kept.save(keys);
    return keys;
  });
}

/** The stored entry of the server, read as any script of the page could. */
function entry(page: Page) {
  return page.evaluate(async () => {
    const database = await new Promise<IDBDatabase>((resolve) => {
      const request = indexedDB.open("rsauth");
      request.onsuccess = () => resolve(request.result);
    });
    const found = await new Promise<{ sealed?: { key: CryptoKey; data: ArrayBuffer } } | undefined>(
      (resolve) => {
        const request = database.transaction("kept").objectStore("kept").get(location.origin);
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
      text: new TextDecoder().decode(found?.sealed?.data ?? new ArrayBuffer(0)),
    };
  });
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
  assert.ok(!stored.text.includes(keys.split(".")[1] ?? keys));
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

  await first.evaluate(() => app.forgetKept(location.origin));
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
      await app.forgetKept(location.origin);
    }
  });
  assert.equal((await entry(next)).exists, false);
  assert.equal(await signIn(next, "account-a"), null);
});

test("another account that signs in deletes the key", async () => {
  const first = await tab();
  const keys = await unlocked(first);
  const second = await tab();
  assert.equal(await signIn(second, "account-b"), null);
  await first.waitForFunction(() => app.ended === 1);
  assert.equal((await entry(second)).sealed, false);
  assert.equal(await first.evaluate((keys) => app.kept.save(keys), keys), false);
  assert.equal(await signIn(first, "account-a"), null);
  assert.equal(await second.evaluate(() => app.ended), 1);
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
  const fresh = await first.evaluate(async () => {
    const keys = app.generateKeys();
    await app.kept.save(keys);
    return keys;
  });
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
    const other = await app.keepUnlocked("https://other.example/", "account-b");
    await other.save(app.generateKeys());
    await app.forgetKept("HTTPS://other.example");
    return [await other.load(), await app.kept.load()];
  });
  assert.deepEqual(left, [null, keys]);
});
