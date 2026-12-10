import { beforeEach, expect, test } from "bun:test";

const stored: Record<string, unknown> = {};
const deleted: string[] = [];
Object.assign(globalThis, {
  chrome: {
    storage: {
      local: {
        get: async (keys: string[]) => Object.fromEntries(keys.filter((key) => key in stored).map((key) => [key, stored[key]])),
        set: async (items: Record<string, unknown>) => Object.assign(stored, items),
        remove: async (keys: string[]) => {
          for (const key of keys) {
            deleted.push(key);
            delete stored[key];
          }
        },
      },
    },
  },
});

const { readSecretKey, removeSecretKey, writeSecretKey } = await import("../../src/shared/store.ts");

beforeEach(() => {
  for (const key of Object.keys(stored)) delete stored[key];
  deleted.length = 0;
});

test("the Secret Key is kept in extension local storage with the day it was kept", async () => {
  expect(await readSecretKey()).toBeNull();
  await writeSecretKey("S1-7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZA-1ES0");
  expect(stored.secretKey).toBe("S1-7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZA-1ES0");
  const read = await readSecretKey();
  expect(read?.key).toBe("S1-7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZA-1ES0");
  expect(typeof read?.kept).toBe("number");
});

test("removing the key takes the day with it and leaves nothing behind", async () => {
  await writeSecretKey("S1-7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZA-1ES0");
  await removeSecretKey();
  expect(deleted).toEqual(["secretKey", "secretKeyKept"]);
  expect(await readSecretKey()).toBeNull();
});

test("a stored value that is not a key reads as no key", async () => {
  stored.secretKey = 42;
  expect(await readSecretKey()).toBeNull();
  stored.secretKey = "";
  expect(await readSecretKey()).toBeNull();
});
