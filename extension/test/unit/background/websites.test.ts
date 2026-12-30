import { expect, test } from "bun:test";

import { mockIndexedDb } from "../indexed-db.ts";
import { mockWasm } from "./wasm-mock.ts";

const url = (value: string | null) => ({ name: "url", type: "url", concealed: value === null, value });
const fields = [
  { name: "username", type: "text", concealed: false, value: "alice" },
  { name: "password", type: "hidden", concealed: true, value: null },
  url(""),
  url("not a website"),
  url(null),
  url("https://one.example.com"),
  url("https://two.example.org:8443/login"),
  { ...url("https://help.example.net"), name: "support" },
  { ...url("https://never.example.com.test"), name: "url-never", type: "text" },
];
const calls: unknown[][] = [];

class FakeVault {
  static describe = () => JSON.stringify({ needsSecretKey: false, account: null });
  static unlock = () => new FakeVault();
  search = () => JSON.stringify([{ id: "i", vault: "v" }]);
  item = () => JSON.stringify({ id: "i", vault: "v", title: "Example", type: "login", fields });
  vaults = () => JSON.stringify([{ id: "v", name: "Personal" }]);
  setField = (...args: unknown[]) => void calls.push(args);
}

mockWasm({ Vault: FakeVault });
mockIndexedDb().indexed.set("vault", new Uint8Array([1]));
Object.assign(globalThis, { chrome: { runtime: { getURL: (path: string) => path } } });
const vault: typeof import("../../../src/background/vault.ts") = await import(`../../../src/background/vault.ts?${"websites"}`);

test("a login is found on each of its websites and named after the one in the tab", async () => {
  expect(await vault.unlock("password")).toBe("unlocked");
  const on = (page: string | null) => {
    const { host, port, fills } = vault.detail("v", "i", page);
    expect(vault.find("v", "i", page)).toMatchObject({ host, port, fills });
    return { host, port, fills };
  };
  expect(on("https://one.example.com/")).toEqual({ host: "one.example.com", port: null, fills: true });
  expect(on("https://www.example.org/")).toEqual({ host: "two.example.org", port: "8443", fills: true });
  for (const page of [null, "https://help.example.net/", "https://never.example.com.test/", "https://example.org.evil.test/"])
    expect(on(page)).toEqual({ host: "one.example.com", port: null, fills: false });
});

test("a new password leaves every website as it was", async () => {
  await vault.setPassword("v", "i", "changed");
  expect(calls).toEqual([["v", "i", "password", "changed"]]);
});
