const DATABASE = "obsidian";
const TABLE = "store";
const KEY = "vault";
const SQLITE_HEADER = "SQLite format 3\0";
const SECRET_KEY = "secretKey";
const SECRET_KEY_KEPT = "secretKeyKept";

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DATABASE, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(TABLE);
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function run<T>(mode: IDBTransactionMode, action: (table: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const db = await open();
  try {
    return await new Promise<T>((resolve, reject) => {
      const transaction = db.transaction(TABLE, mode);
      const request = action(transaction.objectStore(TABLE));
      transaction.oncomplete = () => resolve(request.result);
      transaction.onerror = () => reject(transaction.error);
      transaction.onabort = () => reject(transaction.error);
    });
  } finally {
    db.close();
  }
}

export async function readStore(): Promise<Uint8Array | null> {
  const value = await run("readonly", (table) => table.get(KEY));
  return value instanceof Uint8Array ? value : null;
}

export async function writeStore(bytes: Uint8Array): Promise<void> {
  await run("readwrite", (table) => table.put(bytes, KEY));
}

export async function removeStore(): Promise<void> {
  await run("readwrite", (table) => {
    table.delete(KEY);
    table.delete("accountDeletion");
    return table.put(null, SECRET_KEY);
  });
  await removeLegacySecretKey();
}

type KeptSecretKey = { key: string; kept: number | null };
type Preference = "settings" | "neverSites" | "clipboardClearPending" | "vaultAdded" | "accountDeletion";

function removeLegacySecretKey(): Promise<void> {
  return chrome.storage.local.remove([SECRET_KEY, SECRET_KEY_KEPT]);
}

async function readWithLegacy<T>(name: string, legacyKeys: string[], decode: (stored: Record<string, unknown>) => T): Promise<T> {
  const current: T | undefined = await run("readonly", (table) => table.get(name));
  if (current !== undefined) {
    void chrome.storage.local.remove(legacyKeys).catch(() => undefined);
    return current;
  }
  const legacy = decode(await chrome.storage.local.get(legacyKeys));
  const existing: T | undefined = await run("readwrite", (table) => {
    const request = table.get(name);
    request.onsuccess = () => {
      if (request.result === undefined) table.put(legacy, name);
    };
    return request;
  });
  await chrome.storage.local.remove(legacyKeys).catch(() => undefined);
  return existing === undefined ? legacy : existing;
}

export function readSecretKey(): Promise<KeptSecretKey | null> {
  return readWithLegacy(SECRET_KEY, [SECRET_KEY, SECRET_KEY_KEPT], (stored) => {
    const key = stored[SECRET_KEY];
    const kept = stored[SECRET_KEY_KEPT];
    return typeof key === "string" && key ? { key, kept: typeof kept === "number" ? kept : null } : null;
  });
}

export async function writeSecretKey(key: string): Promise<void> {
  await run("readwrite", (table) => table.put({ key, kept: Date.now() }, SECRET_KEY));
  await removeLegacySecretKey();
}

export async function removeSecretKey(): Promise<void> {
  await run("readwrite", (table) => table.put(null, SECRET_KEY));
  await removeLegacySecretKey();
}

export function readPreference(name: Preference): Promise<unknown> {
  return readWithLegacy(name, [name], (stored) => stored[name] ?? null);
}

export async function writePreference(name: Preference, value: unknown): Promise<void> {
  await run("readwrite", (table) => table.put(value, name));
  await chrome.storage.local.remove(name).catch(() => undefined);
}

export function looksLikeStore(bytes: Uint8Array): boolean {
  return new TextDecoder().decode(bytes.subarray(0, SQLITE_HEADER.length)) === SQLITE_HEADER;
}

export class ByteStore {
  private bytes: Uint8Array | null;
  private writing: Promise<void> = Promise.resolve();

  constructor(bytes: Uint8Array | null) {
    this.bytes = bytes;
  }

  load(): Uint8Array | undefined {
    return this.bytes ?? undefined;
  }

  replace(bytes: Uint8Array): void {
    const copy = new Uint8Array(bytes);
    this.bytes = copy;
    this.writing = this.writing.catch(() => undefined).then(() => writeStore(copy));
  }

  flush(): Promise<void> {
    return this.writing;
  }
}
