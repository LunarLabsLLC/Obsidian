import { beforeEach, expect, test } from "bun:test";
import { mockIndexedDb } from "./indexed-db.ts";

const { indexed, failWrites } = mockIndexedDb();

const stored: Record<string, unknown> = {};
Object.assign(globalThis, {
  chrome: {
    storage: {
      local: {
        get: async (keys: string[]) =>
          Object.fromEntries(keys.filter((key) => key in stored).map((key) => [key, structuredClone(stored[key])])),
        set: async (items: Record<string, unknown>) => Object.assign(stored, structuredClone(items)),
        remove: async (keys: string | string[]) => {
          for (const key of Array.isArray(keys) ? keys : [keys]) delete stored[key];
        },
      },
    },
  },
});

const settings = await import("../../src/background/settings.ts");

beforeEach(() => {
  failWrites(false);
  indexed.clear();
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
  expect(indexed.get("settings")).toEqual({ lockMinutes: 240, clearSeconds: null, offer: false });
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

test("moves save exclusions and does not resurrect a stale list after clearing", async () => {
  stored.neverSites = ["example.com"];
  expect(await settings.neverSites()).toEqual(["example.com"]);
  expect(stored.neverSites).toBeUndefined();
  await settings.clearNever();
  stored.neverSites = ["example.com"];
  expect(await settings.neverSites()).toEqual([]);
});

test("a failed migration leaves save exclusions available for retry", async () => {
  stored.neverSites = ["example.com"];
  failWrites(true);
  await expect(settings.neverSites()).rejects.toThrow("fixture write failed");
  expect(stored.neverSites).toEqual(["example.com"]);
  expect(indexed.has("neverSites")).toBe(false);
  failWrites(false);
  expect(await settings.neverSites()).toEqual(["example.com"]);
  expect(stored.neverSites).toBeUndefined();
});

test("concurrent save-exclusion changes apply in request order", async () => {
  await Promise.all([settings.addNever("example.net"), settings.addNever("example.com")]);
  expect(await settings.neverSites()).toEqual(["example.com", "example.net"]);
  await Promise.all([settings.removeNever("example.com"), settings.addNever("example.org")]);
  expect(await settings.neverSites()).toEqual(["example.net", "example.org"]);
  await Promise.all([settings.addNever("example.com"), settings.clearNever()]);
  expect(await settings.neverSites()).toEqual([]);
});

test("a failed write does not prevent the next queued save exclusion", async () => {
  failWrites(true);
  await expect(settings.addNever("example.com")).rejects.toThrow("fixture write failed");
  failWrites(false);
  await settings.addNever("example.net");
  expect(await settings.neverSites()).toEqual(["example.net"]);
});

test("overlapping settings changes retain both edits", async () => {
  await settings.change(settings.DEFAULTS);
  await Promise.all([settings.change({ lockMinutes: 60 }), settings.change({ clearSeconds: null })]);
  expect(await settings.settings()).toEqual({ lockMinutes: 60, clearSeconds: null, offer: true });
  expect(indexed.get("settings")).toEqual({ lockMinutes: 60, clearSeconds: null, offer: true });
});
