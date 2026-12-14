import { afterEach, beforeEach, expect, test } from "bun:test";

import { mockIndexedDb } from "../indexed-db.ts";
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

const { indexed } = mockIndexedDb();
const stored: Record<string, unknown> = {};
Object.assign(globalThis, {
  chrome: {
    storage: {
      local: {
        get: async (keys: string[]) => Object.fromEntries(keys.filter((key) => key in stored).map((key) => [key, stored[key]])),
        set: async (items: Record<string, unknown>) => Object.assign(stored, items),
        remove: async (keys: string | string[]) => {
          for (const key of Array.isArray(keys) ? keys : [keys]) delete stored[key];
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
  indexed.clear();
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

function fakeTimers(): { fire: (ms: number) => void; pending: (ms: number) => number; restore: () => void } {
  const realSetTimeout = globalThis.setTimeout;
  const realClearTimeout = globalThis.clearTimeout;
  const realNow = Date.now;
  const frozen = realNow();
  Date.now = () => frozen;
  const timers = new Map<number, { ms: number; run: () => void }>();
  let next = 1;
  globalThis.setTimeout = ((handler: () => void, ms: number) => {
    const handle = next++;
    timers.set(handle, { ms, run: handler });
    return handle;
  }) as unknown as typeof setTimeout;
  globalThis.clearTimeout = ((handle: number) => {
    timers.delete(handle);
  }) as unknown as typeof clearTimeout;
  return {
    fire(ms: number) {
      for (const [handle, timer] of [...timers])
        if (timer.ms === ms) {
          timers.delete(handle);
          timer.run();
        }
    },
    pending: (ms: number) => [...timers.values()].filter((timer) => timer.ms === ms).length,
    restore() {
      globalThis.setTimeout = realSetTimeout;
      globalThis.clearTimeout = realClearTimeout;
      Date.now = realNow;
    },
  };
}

const SAVED_MS = 8 * 1000;
const HOLD_MS = 5 * 60 * 1000;
const url = "https://example.com/login";

test("saved closes its frame after eight seconds, is not shown again, and the login waits for undo", async () => {
  const tab = 20;
  const timers = fakeTimers();
  try {
    await prompts.capture(tab, url, "ada", "pw-saved", false);
    const key = claimed(tab);
    const saving = prompts.save(key, tab, "Example", "ada", "v1");
    await flushWrites();
    expect(await saving).toBe(true);
    expect(prompts.view(key, tab)?.state).toBe("saved");
    expect(prompts.forTab(tab, url, "doc")).not.toBeNull();
    expect(timers.pending(SAVED_MS)).toBe(1);

    timers.fire(SAVED_MS);
    expect(prompts.forTab(tab, url, "doc")).toBeNull();
    expect(prompts.view(key, tab)?.state).toBe("saved");
    expect(prompts.noticeFor(tab)?.notice).toEqual({ kind: "saved", host: "example.com", port: null, address: true, vault: "Personal" });

    timers.fire(HOLD_MS);
    expect(prompts.view(key, tab)).toBeNull();
    expect(prompts.noticeFor(tab)).toBeNull();
  } finally {
    timers.restore();
  }
});

test("an interaction inside the prompt starts the eight seconds again, and a closed prompt takes none", async () => {
  const tab = 21;
  const timers = fakeTimers();
  try {
    await prompts.capture(tab, url, "ada", "pw-active", false);
    const key = claimed(tab);
    expect(prompts.touch(key, tab)).toBe(false);
    const saving = prompts.save(key, tab, "Example", "ada", "v1");
    await flushWrites();
    await saving;
    expect(prompts.touch(key, tab)).toBe(true);
    expect(timers.pending(SAVED_MS)).toBe(1);
    timers.fire(SAVED_MS);
    expect(prompts.touch(key, tab)).toBe(false);
    expect(prompts.forTab(tab, url, "doc")).toBeNull();
  } finally {
    timers.restore();
  }
});

test("an update leaves the popup a notice with undo once its frame has closed", async () => {
  const tab = 22;
  logins.push({ vault: "v1", id: "item-u", title: "Example Mail", username: "ada", fills: true, hasPassword: true, password: "old" });
  const timers = fakeTimers();
  try {
    await prompts.capture(tab, url, "ada", "pw-new", false);
    const key = claimed(tab);
    const updating = prompts.update(key, tab, null);
    await flushWrites();
    await updating;
    timers.fire(SAVED_MS);
    expect(prompts.noticeFor(tab)?.notice).toEqual({ kind: "updated", title: "Example Mail" });
    const held = prompts.noticeFor(tab);
    const undoing = prompts.undo(held?.key ?? "", tab);
    await flushWrites();
    expect(await undoing).toBe(true);
    expect(writes).toEqual(["set:item-u:pw-new", "set:item-u:old"]);
    expect(prompts.noticeFor(tab)).toBeNull();
  } finally {
    timers.restore();
  }
});

test("a save prompt, Already saved and a locked login all close at the five-minute mark", async () => {
  const timers = fakeTimers();
  try {
    await prompts.capture(30, url, "ada", "pw-untouched", false);
    const waiting = claimed(30);
    expect(prompts.view(waiting, 30)?.state).toBe("save");
    timers.fire(HOLD_MS);
    expect(prompts.view(waiting, 30)).toBeNull();

    logins.push({ vault: "v1", id: "item-k", title: "Example", username: "ada", fills: true, hasPassword: true, password: "pw-known" });
    await prompts.capture(31, url, "ada", "pw-known", true);
    const known = claimed(31);
    expect(prompts.view(known, 31)?.state).toBe("known");
    timers.fire(HOLD_MS);
    expect(prompts.view(known, 31)).toBeNull();

    unlockedState.value = false;
    await prompts.capture(32, url, "ada", "pw-locked", false);
    const locked = claimed(32);
    expect(prompts.view(locked, 32)?.state).toBe("locked");
    timers.fire(HOLD_MS);
    expect(prompts.view(locked, 32)).toBeNull();
    expect(prompts.lockedFor(32)).toBeNull();
  } finally {
    timers.restore();
  }
});

test("Close on a saved prompt keeps the login for undo, and on a waiting prompt drops it", async () => {
  const timers = fakeTimers();
  try {
    await prompts.capture(40, url, "ada", "pw-close", false);
    const waiting = claimed(40);
    expect(prompts.dismiss(waiting, 40)).toBe(true);
    expect(prompts.view(waiting, 40)).toBeNull();

    await prompts.capture(41, url, "ada", "pw-close-2", false);
    const key = claimed(41);
    const saving = prompts.save(key, 41, "Example", "ada", "v1");
    await flushWrites();
    await saving;
    expect(prompts.dismiss(key, 41)).toBe(true);
    expect(prompts.view(key, 41)?.state).toBe("saved");
    expect(prompts.forTab(41, url, "doc")).toBeNull();
    expect(prompts.noticeFor(41)).not.toBeNull();
  } finally {
    timers.restore();
  }
});
