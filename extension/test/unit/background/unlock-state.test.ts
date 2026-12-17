import { expect, mock, test } from "bun:test";

import { mockIndexedDb } from "../indexed-db.ts";

const PASSWORD = "correct horse battery staple";
const SECRET_KEY = "secret-key-fixture-aaaa-bbbb";
const VAULT_KEY = "vault-key-fixture-cccc-dddd";
const CIPHERTEXT = "SQLite format 3\0sealed-pages";

const touched: string[] = [];
const localWrites: unknown[] = [];

const recordAccess = (area: string) =>
  new Proxy(
    {},
    {
      get: (_target, name) => {
        touched.push(`${area}.${String(name)}`);
        return async () => undefined;
      },
    },
  );

Object.assign(globalThis, {
  chrome: {
    runtime: { getURL: (path: string) => `chrome-extension://fixture/${path}` },
    storage: {
      local: {
        get: async () => ({}),
        set: async (items: unknown) => {
          localWrites.push(items);
        },
        remove: async () => undefined,
      },
      session: recordAccess("storage.session"),
      sync: recordAccess("storage.sync"),
    },
    cookies: recordAccess("cookies"),
  },
});

class FakeVault {
  private key: string | null = VAULT_KEY;

  static describe(): string {
    return JSON.stringify({ needsSecretKey: true, account: null });
  }

  static unlockWithSecretKey(storage: { replace(bytes: Uint8Array): void }, password: string, secretKey: string): FakeVault {
    if (password !== PASSWORD || secretKey !== SECRET_KEY) throw new Error("refused");
    const vault = new FakeVault();
    storage.replace(new TextEncoder().encode(CIPHERTEXT));
    return vault;
  }

  static unlock(): FakeVault {
    throw new Error("refused");
  }

  search(): string {
    if (!this.key) throw new Error("locked");
    return "[]";
  }

  vaults(): string {
    return "[]";
  }

  lock(): void {
    this.key = null;
  }
}

mock.module("obsidian-vault", () => ({
  default: async () => undefined,
  Vault: FakeVault,
  generatePassword: () => "",
  generatePassphrase: () => "",
  passwordEntropy: () => 0,
  passphraseEntropy: () => 0,
}));

const { indexed } = mockIndexedDb();
indexed.set("vault", new TextEncoder().encode(`${CIPHERTEXT}-before`));
indexed.set("secretKey", { key: SECRET_KEY, kept: 1 });
const keptBefore = structuredClone(indexed.get("secretKey"));

const freshVault = (tag: string): Promise<typeof import("../../../src/background/vault.ts")> =>
  import(`../../../src/background/vault.ts?${tag}`);
const vault = await freshVault("unlock-state");

function persisted(): string {
  const text = (value: unknown) => (value instanceof Uint8Array ? new TextDecoder().decode(value) : JSON.stringify(value));
  const entries = [...indexed].filter(([name]) => name !== "secretKey").map(([name, value]) => `${name}=${text(value)}`);
  return [...entries, ...localWrites.map(text)].join("\n");
}

test("unlocking and locking write no master password, Secret Key or vault key to persistent storage", async () => {
  expect(await vault.unlock(PASSWORD)).toBe("unlocked");
  expect(vault.isUnlocked()).toBe(true);
  vault.lock();
  await vault.unlock(PASSWORD);

  const stored = persisted();
  expect(stored).toContain(CIPHERTEXT);
  for (const secret of [PASSWORD, SECRET_KEY, VAULT_KEY]) expect(stored).not.toContain(secret);
  expect(indexed.get("secretKey")).toEqual(keptBefore);
  expect(touched).toEqual([]);
  expect(localWrites).toEqual([]);
});

test("a restarted background starts locked because unlock state lives only in its memory", async () => {
  expect(vault.isUnlocked()).toBe(true);
  const restarted = await freshVault("restart");
  expect(restarted).not.toBe(vault);
  expect(restarted.isUnlocked()).toBe(false);
  expect(restarted.lockEpoch()).toBe(0);
  expect(touched).toEqual([]);
  vault.lock();
});
