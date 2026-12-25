import { afterAll, beforeEach, expect, test } from "bun:test";

import { mockIndexedDb } from "../indexed-db.ts";
import { useVaultMock } from "./vault-mock.ts";
import { mockWasm } from "./wasm-mock.ts";

const SERVER = "https://vault.example";
let calls = 0;
let running = 0;
let most = 0;
let epoch = 1;
let dueAt: number | null = null;

mockWasm({ decodeDeletionStatus: () => JSON.stringify({ dueAt, blockingOrgs: [] }) });
Object.assign(globalThis, {
  chrome: {
    runtime: { getURL: (path: string) => `chrome-extension://fixture/${path}` },
    storage: { local: { get: async () => ({}), remove: async () => undefined } },
  },
});

const { clearDeletionAccountGone, knownAccountDeletion, readAccountDeletion } = await import("../../../src/background/deletion.ts");

const realFetch = globalThis.fetch;

beforeEach(() => {
  mockIndexedDb();
  calls = 0;
  running = 0;
  most = 0;
  epoch = 1;
  dueAt = null;
  clearDeletionAccountGone();
  useVaultMock({
    isUnlocked: () => true,
    lockEpoch: () => epoch,
    core: () => ({
      linkedServer: () => SERVER,
      deletionContext: () => JSON.stringify({ server: SERVER, account: "aa", device: "bb" }),
      deletionRequest: () => JSON.stringify({ method: "GET", url: `${SERVER}/v1/account/deletion`, headers: {}, body: [] }),
    }),
  });
  globalThis.fetch = (async () => {
    calls += 1;
    running += 1;
    most = Math.max(most, running);
    await new Promise((resolve) => setTimeout(resolve, 5));
    running -= 1;
    return new Response(new Uint8Array([1]));
  }) as unknown as typeof fetch;
});

test("the state pages draw from never waits for the server", async () => {
  expect(knownAccountDeletion()).toEqual({ server: SERVER, deletion: null, accountGone: false });
  expect(calls).toBe(0);
  dueAt = 1_800_000_000;
  await readAccountDeletion();
  expect(knownAccountDeletion().deletion?.dueAt).toBe(1_800_000_000);
  epoch = 2;
  expect(knownAccountDeletion().deletion).toBeNull();
  expect(calls).toBe(1);
});

test("deletion requests run one at a time", async () => {
  await Promise.all([readAccountDeletion(), readAccountDeletion(), readAccountDeletion()]);
  expect(calls).toBe(3);
  expect(most).toBe(1);
});

afterAll(() => {
  globalThis.fetch = realFetch;
});
