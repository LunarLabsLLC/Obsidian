import { beforeEach, expect, test } from "bun:test";

import { mockIndexedDb } from "../indexed-db.ts";
import { useVaultMock } from "./vault-mock.ts";

let unlocked = false;
let pendingHasVault: (() => void)[] = [];

let rejectIcon = false;
const icons: string[] = [];
const titles: string[] = [];
Object.assign(globalThis, {
  chrome: {
    action: {
      setIcon: async ({ path }: { path: Record<string, string> }) => {
        if (rejectIcon) throw new Error("icon rejected");
        icons.push(path[16]);
      },
      setTitle: async ({ title }: { title: string }) => {
        titles.push(title);
      },
    },
  },
});

const { refreshIcon, startLifecycle, vaultAdded } = await import("../../../src/background/lifecycle.ts");

const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

beforeEach(() => {
  useVaultMock({
    isUnlocked: () => unlocked,
    hasVault: () => new Promise<boolean>((resolve) => pendingHasVault.push(() => resolve(true))),
    lock: () => undefined,
    onLockChange: () => undefined,
  });
  unlocked = false;
  rejectIcon = false;
  pendingHasVault = [];
  icons.length = 0;
  titles.length = 0;
});

test("a slow locked refresh that finishes last does not overwrite the unlocked one", async () => {
  const locked = refreshIcon();
  await settle();
  unlocked = true;
  const afterUnlock = refreshIcon();
  await settle();
  while (pendingHasVault.length) pendingHasVault.shift()?.();
  await Promise.all([locked, afterUnlock]);
  expect(titles.at(-1)).toBe("Obsidian (unlocked)");
  expect(icons.at(-1)).toBe("icons/unlocked-16.png");
});

test("a locked state with a vault is shown when nothing newer follows", async () => {
  const refresh = refreshIcon();
  await settle();
  pendingHasVault.shift()?.();
  await refresh;
  expect(titles.at(-1)).toBe("Obsidian (locked)");
  expect(icons.at(-1)).toBe("icons/locked-16.png");
});

test("a failed refresh does not stop later refreshes", async () => {
  const failing = refreshIcon();
  await settle();
  rejectIcon = true;
  pendingHasVault.shift()?.();
  await expect(failing).rejects.toThrow("icon rejected");
  rejectIcon = false;
  unlocked = true;
  await refreshIcon();
  expect(titles.at(-1)).toBe("Obsidian (unlocked)");
});

test("a vault added by the setup page drops the cached shape and redraws the icon", async () => {
  let forgotten = 0;
  useVaultMock({
    isUnlocked: () => false,
    hasVault: async () => true,
    forgetShape: () => {
      forgotten += 1;
    },
  });
  await vaultAdded();
  expect(forgotten).toBe(1);
  expect(titles.at(-1)).toBe("Obsidian (locked)");
  expect(icons.at(-1)).toBe("icons/locked-16.png");
});

test("startup keeps clipboard cleanup pending when the offscreen clear fails", async () => {
  const originalChrome = chrome;
  const originalIndexedDb = indexedDB;
  try {
    const { indexed } = mockIndexedDb();
    indexed.set("clipboardClearPending", true);
    useVaultMock({
      isUnlocked: () => false,
      hasVault: async () => true,
      onLockChange: () => undefined,
    });
    let closed = false;
    Object.assign(globalThis, {
      chrome: {
        ...originalChrome,
        idle: { setDetectionInterval: () => undefined, onStateChanged: { addListener: () => undefined } },
        storage: { local: { remove: async () => undefined, get: async () => ({}) } },
        runtime: {
          getURL: () => "offscreen.html",
          getContexts: async () => [{ documentUrl: "offscreen.html" }],
          ContextType: { OFFSCREEN_DOCUMENT: "OFFSCREEN_DOCUMENT" },
          sendMessage: async () => false,
        },
        offscreen: {
          closeDocument: async () => {
            closed = true;
          },
        },
      },
    });
    startLifecycle();
    await settle();
    expect(closed).toBe(true);
    expect(indexed.get("clipboardClearPending")).toBe(true);
  } finally {
    Object.assign(globalThis, { chrome: originalChrome, indexedDB: originalIndexedDb });
  }
});
