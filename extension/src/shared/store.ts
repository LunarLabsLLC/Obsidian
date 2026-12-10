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
  await run("readwrite", (table) => table.delete(KEY));
  await removeSecretKey();
}

export async function readSecretKey(): Promise<{ key: string; kept: number | null } | null> {
  const stored = await chrome.storage.local.get([SECRET_KEY, SECRET_KEY_KEPT]);
  const key = stored[SECRET_KEY];
  if (typeof key !== "string" || !key) return null;
  const kept = stored[SECRET_KEY_KEPT];
  return { key, kept: typeof kept === "number" ? kept : null };
}

export async function writeSecretKey(key: string): Promise<void> {
  await chrome.storage.local.set({ [SECRET_KEY]: key, [SECRET_KEY_KEPT]: Date.now() });
}

export async function removeSecretKey(): Promise<void> {
  await chrome.storage.local.remove([SECRET_KEY, SECRET_KEY_KEPT]);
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
