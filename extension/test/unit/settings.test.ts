import { beforeEach, expect, test } from "bun:test";

const stored: Record<string, unknown> = {};
Object.assign(globalThis, {
  chrome: {
    storage: {
      local: {
        get: async (key: string) => (key in stored ? { [key]: structuredClone(stored[key]) } : {}),
        set: async (items: Record<string, unknown>) => Object.assign(stored, structuredClone(items)),
        remove: async (key: string) => {
          delete stored[key];
        },
      },
    },
  },
});

const settings = await import("../../src/background/settings.ts");

beforeEach(() => {
  for (const key of Object.keys(stored)) delete stored[key];
});

test("defaults are 15 minutes, 30 seconds and prompts on", async () => {
  expect(settings.DEFAULTS).toEqual({ lockMinutes: 15, clearSeconds: 30, offer: true });
  expect(await settings.change({})).toEqual(settings.DEFAULTS);
});

test("only the offered lock and clipboard times are kept, and never clears nothing", async () => {
  expect(await settings.change({ lockMinutes: 240, clearSeconds: null, offer: false })).toEqual({
    lockMinutes: 240,
    clearSeconds: null,
    offer: false,
  });
  expect(stored.settings).toEqual({ lockMinutes: 240, clearSeconds: null, offer: false });
  const rejected = await settings.change({ lockMinutes: 0, clearSeconds: 5 } as never);
  expect(rejected.lockMinutes).toBe(15);
  expect(rejected.clearSeconds).toBe(30);
});

test("never-asked sites are a sorted set that can be undone and cleared", async () => {
  await settings.addNever("example.net");
  await settings.addNever("example.com");
  await settings.addNever("example.net");
  expect(await settings.neverSites()).toEqual(["example.com", "example.net"]);
  expect(await settings.isNever("example.com")).toBe(true);
  await settings.removeNever("example.com");
  expect(await settings.isNever("example.com")).toBe(false);
  await settings.clearNever();
  expect(await settings.neverSites()).toEqual([]);
});
