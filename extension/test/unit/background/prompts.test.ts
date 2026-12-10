import { afterEach, beforeEach, expect, test } from "bun:test";

import { useVaultMock } from "./vault-mock.ts";

const unlockedState = { value: true };
const logins: {
  vault: string;
  id: string;
  title: string;
  username: string | null;
  fills: boolean;
  hasPassword: boolean;
  password: string;
}[] = [];
const writes: string[] = [];
const releasers: (() => void)[] = [];
const failures = { next: false };

async function flushWrites(): Promise<void> {
  await settle();
  while (releasers.length) releasers.shift()?.();
  await settle();
}

const stored: Record<string, unknown> = {};
Object.assign(globalThis, {
  chrome: {
    storage: {
      local: {
        get: async (key: string) => (key in stored ? { [key]: stored[key] } : {}),
        set: async (items: Record<string, unknown>) => Object.assign(stored, items),
        remove: async (key: string) => {
          delete stored[key];
        },
      },
    },
    tabs: { sendMessage: async () => undefined },
    action: { openPopup: () => undefined },
    runtime: { getPlatformInfo: () => undefined },
  },
});

const prompts = await import("../../../src/background/prompts.ts");
const settings = await import("../../../src/background/settings.ts");

const realSetInterval = globalThis.setInterval;
const realClearInterval = globalThis.clearInterval;
const intervals = new Set<unknown>();

function claimed(tab: number): string {
  prompts.arrived(tab, "doc", "https://example.com/login");
  const credential = prompts.forTab(tab, "https://example.com/login", "doc");
  const key = prompts.claim(credential ?? "", tab, "frame");
  if (!key) throw new Error("not claimed");
  return key;
}

async function settle(): Promise<void> {
  await new Promise((resolve) => realSetInterval(resolve as () => void, 0));
}

beforeEach(async () => {
  useVaultMock({
    isUnlocked: () => unlockedState.value,
    vaults: () => [{ id: "v1", name: "Personal" }],
    candidates: () => logins,
    reveal: (_vault: string, id: string) => logins.find((login) => login.id === id)?.password ?? "",
    addLogin: async (_vault: string, title: string) => {
      await new Promise<void>((resolve) => releasers.push(resolve));
      if (failures.next) {
        failures.next = false;
        throw new Error("write failed");
      }
      writes.push(`add:${title}`);
      return `item-${writes.length}`;
    },
    setPassword: async (_vault: string, id: string, password: string) => {
      await new Promise<void>((resolve) => releasers.push(resolve));
      if (failures.next) {
        failures.next = false;
        throw new Error("write failed");
      }
      writes.push(`set:${id}:${password}`);
      const login = logins.find((candidate) => candidate.id === id);
      if (login) login.password = password;
    },
    trash: async () => undefined,
  });
  for (const key of Object.keys(stored)) delete stored[key];
  await settings.change({ offer: true });
  unlockedState.value = true;
  logins.length = 0;
  writes.length = 0;
  releasers.length = 0;
  failures.next = false;
  intervals.clear();
  globalThis.setInterval = ((handler: () => void, ms: number) => {
    const handle = realSetInterval(handler, ms);
    intervals.add(handle);
    return handle;
  }) as typeof setInterval;
  globalThis.clearInterval = ((handle: never) => {
    intervals.delete(handle);
    realClearInterval(handle);
  }) as typeof clearInterval;
});

afterEach(() => {
  prompts.dropAll();
  for (const handle of intervals) realClearInterval(handle as never);
  globalThis.setInterval = realSetInterval;
  globalThis.clearInterval = realClearInterval;
});

test("two save presses for one prompt write one login", async () => {
  const tab = 1;
  await prompts.capture(tab, "https://example.com/login", "ada", "pw-1", false);
  const key = claimed(tab);
  const first = prompts.save(key, tab, "Example", "ada", "v1");
  const second = prompts.save(key, tab, "Example", "ada", "v1");
  await flushWrites();
  const results = await Promise.all([first, second]);
  expect(writes).toEqual(["add:Example"]);
  expect(results.filter(Boolean)).toHaveLength(1);
});

test("two update presses write once and undo restores the original password", async () => {
  const tab = 2;
  logins.push({ vault: "v1", id: "item-a", title: "Example", username: "ada", fills: true, hasPassword: true, password: "old" });
  await prompts.capture(tab, "https://example.com/login", "ada", "new", false);
  const key = claimed(tab);
  const first = prompts.update(key, tab, null);
  const second = prompts.update(key, tab, null);
  await flushWrites();
  await Promise.all([first, second]);
  expect(writes).toEqual(["set:item-a:new"]);
  const undoing = prompts.undo(key, tab);
  await flushWrites();
  await undoing;
  expect(writes).toEqual(["set:item-a:new", "set:item-a:old"]);
});

test("a failed store can be pressed again", async () => {
  const tab = 3;
  await prompts.capture(tab, "https://example.com/login", "ada", "pw-1", false);
  const key = claimed(tab);
  failures.next = true;
  const first = prompts.save(key, tab, "Example", "ada", "v1").catch(() => "failed");
  await flushWrites();
  expect(await first).toBe("failed");
  const again = prompts.save(key, tab, "Example", "ada", "v1");
  await flushWrites();
  expect(await again).toBe(true);
  expect(writes).toEqual(["add:Example"]);
});
test("a keep-alive runs while a login waits and stops when nothing waits", async () => {
  const tab = 4;
  unlockedState.value = false;
  expect(intervals.size).toBe(0);
  await prompts.capture(tab, "https://example.com/login", "ada", "pw-1", false);
  expect(intervals.size).toBe(1);
  prompts.dropTab(tab);
  expect(intervals.size).toBe(0);
});

test("one keep-alive serves several waiting logins", async () => {
  unlockedState.value = false;
  await prompts.capture(5, "https://example.com/login", "ada", "pw-1", false);
  await prompts.capture(6, "https://example.com/login", "ada", "pw-2", false);
  expect(intervals.size).toBe(1);
  prompts.dropTab(5);
  expect(intervals.size).toBe(1);
  prompts.dropAll();
  expect(intervals.size).toBe(0);
});

test("after unlock a typed login that is already saved stays as Already saved", async () => {
  const tab = 7;
  logins.push({ vault: "v1", id: "item-known", title: "Example", username: "ada", fills: true, hasPassword: true, password: "pw-same" });
  unlockedState.value = false;
  await prompts.capture(tab, "https://example.com/login", "ada", "pw-same", false);
  const key = claimed(tab);
  expect(prompts.view(key, tab)?.state).toBe("locked");
  unlockedState.value = true;
  expect(prompts.afterUnlock(tab)).toEqual({ kind: "already-saved", title: "Example" });
  expect(prompts.view(key, tab)?.state).toBe("known");
  expect(prompts.view(key, tab)?.item?.title).toBe("Example");
  expect(prompts.view(key, tab)?.password).toBe("");
  expect(intervals.size).toBe(0);
});

test("a waiting login reaches its page again when the worker forgot which document greeted", async () => {
  const tab = 8;
  unlockedState.value = false;
  await prompts.capture(tab, "https://example.com/login", "ada", "pw-1", false);
  const credential = prompts.forTab(tab, "https://example.com/login", "fresh-document");
  expect(credential).not.toBeNull();
  expect(prompts.claim(credential ?? "", tab, "frame")).not.toBeNull();
  expect(prompts.forTab(tab, "https://example.com/login", "another-document")).toBeNull();
});

test("never and save as new change nothing while a store is in flight", async () => {
  const tab = 9;
  logins.push({ vault: "v1", id: "item-b", title: "Example", username: "ada", fills: true, hasPassword: true, password: "old" });
  await prompts.capture(tab, "https://example.com/login", "ada", "new", false);
  const key = claimed(tab);
  const storing = prompts.update(key, tab, null);
  expect(prompts.asNew(key, tab)).toBe(false);
  expect(await prompts.never(key, tab)).toBe(false);
  await flushWrites();
  expect(await storing).toBe(true);
  expect(writes).toEqual(["set:item-b:new"]);
  expect(prompts.view(key, tab)?.state).toBe("updated");
});

test("a missed sign-in is held for its tab and site", () => {
  prompts.miss(7, "https://example.com/login");
  expect(prompts.missedOn(7, "https://app.example.com/")).toBe(true);
  expect(prompts.missedOn(8, "https://example.com/login")).toBe(false);
  expect(prompts.missedOn(7, "https://example.com/login")).toBe(true);
});

test("a capture, another site, a closed tab, a lock and five minutes each drop a missed sign-in", async () => {
  const url = "https://example.com/login";
  const held = () => prompts.missedOn(7, url);

  prompts.miss(7, url);
  await prompts.capture(7, url, "sam", "typed-pw", false);
  expect(held()).toBe(false);
  prompts.miss(7, url);
  expect(held()).toBe(false);
  prompts.dropTab(7);

  prompts.miss(7, url);
  prompts.arrived(7, "next", "https://other.example/");
  expect(held()).toBe(false);

  prompts.miss(7, url);
  prompts.dropTab(7);
  expect(held()).toBe(false);

  prompts.miss(7, url);
  prompts.dropAll();
  expect(held()).toBe(false);

  prompts.miss(7, url);
  const now = Date.now;
  Date.now = () => now() + 5 * 60 * 1000;
  const late = held();
  Date.now = now;
  expect(late).toBe(false);
  expect(held()).toBe(false);
});
