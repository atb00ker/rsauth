// Keeps a browser unlocked across reloads and restarts, until sign-out (ADR-030). The data key is
// stored in IndexedDB, encrypted under a WebCrypto key that cannot be exported, one entry for each
// server. A script that runs in the page can still use it while the person is signed in.
//
// The application calls `keepUnlocked` once it knows who is signed in, and `forgetKept` at every
// end of a session: sign-out, a session the server ended, and a start without a session.

import {
  type Header,
  isVaultError,
  type Keys,
  type Memory,
  type RetiredKey,
  type Standing,
  standing,
} from "#vault";

const DATABASE = "rsauth";
const STORE = "kept";
const CHANNEL = "rsauth/vault/kept";
const LABEL = "rsauth/vault/kept/v1";

/**
 * The stored entry of a server. `signIn` changes whenever a sign-in ends or another begins. `kid`
 * names the last key kept, and `replaced` the ones before it, which are never kept again.
 */
type Entry = {
  account: string;
  signIn: string;
  kid?: string;
  replaced?: string[];
  sealed?: SealedKey;
};
type SealedKey = { key: CryptoKey; iv: Uint8Array<ArrayBuffer>; data: ArrayBuffer };

/** What `KeptKeys.standing` answers: `standing`, with the keys to use when it is `ready`. */
export type KeptStanding =
  | (Extract<Standing, { standing: "ready" }> & { keys: Keys })
  | Exclude<Standing, { standing: "ready" }>;

/** The kept key of one signed-in account. */
export type KeptKeys = {
  /** The kept key, or `null`: none, no usable storage, or this sign-in ended. */
  load(): Promise<Keys | null>;
  /**
   * Keeps `keys`. `false` when this sign-in ended, when a later key took their place, or without
   * usable storage.
   */
  save(keys: Keys): Promise<boolean>;
  /** Deletes the kept key while the person stays signed in: it was replaced. */
  drop(): Promise<void>;
  /**
   * `standing` with the kept key, or with `held` (just unlocked, or handed over by the server).
   * Saves a key that is `ready`, and deletes one that was replaced.
   */
  standing(
    memory: Memory,
    header: Header | null,
    retired: RetiredKey[],
    held?: Keys
  ): Promise<KeptStanding>;
  /** Stops watching for the end of this sign-in. */
  close(): void;
};

function serverName(server: string): string {
  return server.trim().replace(/\/+$/, "").toLowerCase();
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, 1);
    request.onupgradeneeded = () => {
      request.result.createObjectStore(STORE);
    };
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

/** Runs `change` in one transaction and resolves once that is committed. */
async function transaction<T>(
  change: (store: IDBObjectStore, entry: Entry | undefined) => T,
  server: string
): Promise<T> {
  const database = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      // Strict: a deletion is on the disk when sign-out reports it done.
      const running = database.transaction(STORE, "readwrite", { durability: "strict" });
      const store = running.objectStore(STORE);
      const request = store.get(server);
      let result: T;
      request.onsuccess = () => {
        result = change(store, request.result as Entry | undefined);
      };
      running.oncomplete = () => resolve(result);
      running.onabort = () => reject(running.error);
    });
  } finally {
    database.close();
  }
}

/** Tells every tab, this one included, to look at the entry of `server` again. */
function announce(server: string): void {
  if (typeof BroadcastChannel !== "undefined") {
    const channel = new BroadcastChannel(CHANNEL);
    channel.postMessage(server);
    channel.close();
  }
}

function bound(server: string, account: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(JSON.stringify([LABEL, server, account]));
}

async function seal(server: string, account: string, keys: Keys): Promise<SealedKey> {
  const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: bound(server, account) },
    key,
    new TextEncoder().encode(keys)
  );
  return { key, iv, data };
}

/**
 * The kept key of `account` (the id from `GET /auth/me`) at `server` (the address the requests go
 * to). Call it once the person is signed in, at every start too. It deletes the key of another
 * account of that server. `onEnd` runs when this sign-in ends, in this tab or another: drop the
 * key from memory there.
 *
 * Without usable storage (no IndexedDB, or a page that is not a secure context) nothing is kept,
 * and the person unlocks again after a reload.
 */
export async function keepUnlocked(
  server: string,
  account: string,
  onEnd?: () => void
): Promise<KeptKeys> {
  const name = serverName(server);
  let channel: BroadcastChannel | undefined;
  let signIn: string | undefined;

  const current = (entry: Entry | undefined): entry is Entry =>
    signIn !== undefined && entry?.signIn === signIn;
  const close = () => {
    channel?.close();
    channel = undefined;
  };

  if (onEnd !== undefined && typeof BroadcastChannel !== "undefined") {
    channel = new BroadcastChannel(CHANNEL);
    channel.onmessage = async (message: MessageEvent<unknown>) => {
      if (message.data !== name || signIn === undefined) {
        return;
      }
      const stands = await transaction((_, entry) => current(entry), name).catch(() => false);
      if (!stands && channel !== undefined) {
        close();
        onEnd();
      }
    };
  }

  try {
    const began = await transaction((store, entry) => {
      if (entry?.account === account) {
        return { signIn: entry.signIn, replaced: false };
      }
      const next: Entry = { account, signIn: crypto.randomUUID() };
      store.put(next, name);
      return { signIn: next.signIn, replaced: entry !== undefined };
    }, name);
    signIn = began.signIn;
    if (began.replaced) {
      announce(name);
    }
  } catch {
    // No usable storage: nothing is kept.
  }

  const load = async (): Promise<Keys | null> => {
    try {
      const entry = await transaction((_, found) => found, name);
      if (!current(entry) || entry.sealed === undefined) {
        return null;
      }
      const { key, iv, data } = entry.sealed;
      const additionalData = bound(name, account);
      const text = await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData }, key, data);
      return new TextDecoder().decode(text);
    } catch {
      return null;
    }
  };

  const save = async (keys: Keys): Promise<boolean> => {
    try {
      const sealed = await seal(name, account, keys);
      const kid = keys.slice(0, keys.indexOf("."));
      return await transaction((store, entry) => {
        if (!current(entry) || entry.replaced?.includes(kid)) {
          return false;
        }
        const replaced = entry.replaced ?? [];
        const before = entry.kid === undefined || entry.kid === kid ? [] : [entry.kid];
        store.put({ ...entry, kid, replaced: [...replaced, ...before], sealed }, name);
        return true;
      }, name);
    } catch {
      return false;
    }
  };

  const drop = async (): Promise<void> => {
    if (signIn === undefined) {
      return;
    }
    await transaction((store, entry) => {
      if (current(entry)) {
        const { sealed: _, ...rest } = entry;
        store.put(rest, name);
      }
    }, name);
  };

  return {
    load,
    save,
    drop,
    close,
    async standing(memory, header, retired, held) {
      const keys = held ?? (await load());
      let stood: Standing;
      try {
        stood = standing(keys, memory, header, retired);
      } catch (error) {
        // Other errors say that the server misbehaves, not that the key ended.
        if (isVaultError(error, "StartedOver")) {
          await drop();
        }
        throw error;
      }
      if (stood.standing === "ready" && keys !== null) {
        await save(keys);
        return { ...stood, keys };
      }
      // Without a key to compare, a failed read must not delete a good one.
      if (keys !== null && (stood.standing === "ask_server" || stood.standing === "locked")) {
        await drop();
      }
      return stood as Exclude<Standing, { standing: "ready" }>;
    },
  };
}

/**
 * Deletes what `server` kept. Call it at sign-out, when the server ends the session (`401`), and at
 * a start without a session. Every tab's `onEnd` runs. It rejects when the storage could not be
 * changed: sign out all the same, and say that the browser may still hold the key.
 */
export async function forgetKept(server: string): Promise<void> {
  if (typeof indexedDB === "undefined") {
    return;
  }
  const name = serverName(server);
  await transaction((store) => {
    store.delete(name);
  }, name);
  announce(name);
}
