import { mock } from "bun:test";

type VaultMock = Record<string, (...args: never[]) => unknown>;

const names = [
  "onLockChange",
  "isUnlocked",
  "core",
  "lockEpoch",
  "hasVault",
  "shape",
  "forgetShape",
  "unreadable",
  "needsSecretKey",
  "unlock",
  "forgetSecretKey",
  "lock",
  "candidates",
  "find",
  "vaults",
  "personalVault",
  "detail",
  "reveal",
  "totp",
  "addLogin",
  "setPassword",
  "trash",
  "setExact",
  "passkeysFor",
  "registerPasskey",
  "assertPasskey",
  "touch",
  "recent",
  "flush",
  "flushForCopy",
  "removeVault",
  "generate",
];

const active: VaultMock = {};

export function useVaultMock(parts: VaultMock): void {
  for (const key of Object.keys(active)) delete active[key];
  Object.assign(active, parts);
}

mock.module("../../../src/background/vault.ts", () =>
  Object.fromEntries(
    names.map((name) => [
      name,
      (...args: never[]) => {
        const impl = active[name];
        if (!impl) throw new Error(`vault.${name} is not mocked`);
        return impl(...args);
      },
    ]),
  ),
);
