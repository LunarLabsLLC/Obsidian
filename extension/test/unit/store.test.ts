import { beforeEach, expect, test } from "bun:test";
import { mockIndexedDb } from "./indexed-db.ts";

const stored: Record<string, unknown> = {};
const FIXTURE_KEY = "synthetic-test-key";
const { indexed, failWrites } = mockIndexedDb();
Object.assign(globalThis, {
  chrome: {
    storage: {
      local: {
        get: async (keys: string[]) => Object.fromEntries(keys.filter((key) => key in stored).map((key) => [key, stored[key]])),
        set: async (items: Record<string, unknown>) => Object.assign(stored, items),
        remove: async (keys: string[]) => {
          for (const key of keys) {
            delete stored[key];
          }
        },
      },
    },
  },
});

const { readPreference, readSecretKey, removeSecretKey, writePreference, writeSecretKey } = await import("../../src/shared/store.ts");

beforeEach(() => {
  for (const key of Object.keys(stored)) delete stored[key];
  indexed.clear();
  failWrites(false);
});

test("keeps the Secret Key and its retention time in extension IndexedDB", async () => {
  expect(await readSecretKey()).toBeNull();
  await writeSecretKey(FIXTURE_KEY);
  const read = await readSecretKey();
  expect(read?.key).toBe(FIXTURE_KEY);
  expect(typeof read?.kept).toBe("number");
  expect(Object.keys(stored)).toEqual([]);
});

test("migrates a legacy key and preserves its retention time", async () => {
  Object.assign(stored, { secretKey: FIXTURE_KEY, secretKeyKept: 123 });
  expect(await readSecretKey()).toEqual({ key: FIXTURE_KEY, kept: 123 });
  expect(Object.keys(stored)).toEqual([]);
});

test("migration failure preserves the legacy key for retry", async () => {
  Object.assign(stored, { secretKey: FIXTURE_KEY, secretKeyKept: 123 });
  failWrites(true);
  await expect(readSecretKey()).rejects.toThrow("fixture write failed");
  expect(Object.keys(stored)).toEqual(["secretKey", "secretKeyKept"]);
  failWrites(false);
  expect(await readSecretKey()).toEqual({ key: FIXTURE_KEY, kept: 123 });
});

test("removing the key also prevents a stale legacy copy from returning", async () => {
  await writeSecretKey(FIXTURE_KEY);
  await removeSecretKey();
  stored.secretKey = FIXTURE_KEY;
  expect(await readSecretKey()).toBeNull();
  expect(Object.keys(stored)).toEqual([]);
});

test("a stored legacy value that is not a key reads as no key", async () => {
  stored.secretKey = 42;
  expect(await readSecretKey()).toBeNull();
});

test("the vault added date moves out of extension storage and a removed date stays removed", async () => {
  expect(await readPreference("vaultAdded")).toBeNull();
  indexed.clear();
  stored.vaultAdded = 123;
  expect(await readPreference("vaultAdded")).toBe(123);
  expect(Object.keys(stored)).toEqual([]);
  await writePreference("vaultAdded", 456);
  stored.vaultAdded = 789;
  expect(await readPreference("vaultAdded")).toBe(456);
  await writePreference("vaultAdded", null);
  stored.vaultAdded = 789;
  expect(await readPreference("vaultAdded")).toBeNull();
  expect(Object.keys(stored)).toEqual([]);
});
