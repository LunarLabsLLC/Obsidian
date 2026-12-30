import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createAccountVault, createVault, initSync, Vault } from "obsidian-setup";

export const PASSWORD = "e2e only master password, not a real one";
export const BANK = { title: "Example Bank", username: "alice@bank.example", password: "e2e-Bank-pw-1!not-real", totp: "JBSWY3DPEHPK3PXP" };
export const TEAM = [
  { title: "Team Ivy", username: "ivy@team.example", password: "e2e-Team-ivy-13!not-real" },
  { title: "Team Jo", username: "jo@team.example", password: "e2e-Team-jo-14!not-real" },
];
export const CROWD = [
  {
    title: "Northern Regional Credit Union Business Online Banking for the Finance Team",
    username: "a.very.long.administrative.account.name+obsidian.review.of.the.finance.team@crowd.example",
    password: "e2e-Crowd-1!not-real",
  },
  { title: "Crowd Two", username: "two@crowd.example", password: "e2e-Crowd-2!not-real" },
  { title: "Crowd Three", username: "three@crowd.example", password: "e2e-Crowd-3!not-real" },
  { title: "Crowd Four", username: "four@crowd.example", password: "e2e-Crowd-4!not-real" },
  { title: "Crowd Five", username: "five@crowd.example", password: "e2e-Crowd-5!not-real" },
];
export const MAIL = { title: "Example Mail", username: "mara@mail.example", password: "e2e-Mail-pw-2!not-real" };
export const SSO = { title: "Example SSO", username: "sso@sso.example" };
export const CANARY = "e2e-canary-note-never-in-a-page";

class Memory {
  bytes: Uint8Array | undefined;
  load() {
    return this.bytes;
  }
  replace(bytes: Uint8Array) {
    this.bytes = new Uint8Array(bytes);
  }
}

function loadSetupModule(): void {
  initSync({ module: readFileSync(join(import.meta.dir, "../../../target/obsidian-wasm/setup/obsidian-setup_bg.wasm")) });
}

export function accountVaultBytes(port: number): { bytes: Uint8Array; secretKey: string } {
  loadSetupModule();
  const storage = new Memory();
  const secretKey = createAccountVault(storage, PASSWORD, "constrained");
  const vault = Vault.unlockWithSecretKey(storage, PASSWORD, secretKey);
  vault.addItem(
    vault.personalVault(),
    JSON.stringify({
      type: "login",
      title: BANK.title,
      fields: [
        { name: "username", type: "text", value: BANK.username },
        { name: "password", type: "hidden", value: BANK.password },
        { name: "url", type: "url", value: `http://bank.example:${port}/login` },
      ],
    }),
  );
  vault.lock();
  if (!storage.bytes) throw new Error("vault was not written");
  return { bytes: storage.bytes, secretKey };
}

export function websitesVaultBytes(websites: string[], neverOffered: string): Uint8Array {
  loadSetupModule();
  const storage = new Memory();
  createVault(storage, PASSWORD, "constrained");
  const vault = Vault.unlock(storage, PASSWORD);
  vault.addItem(
    vault.personalVault(),
    JSON.stringify({
      type: "login",
      title: BANK.title,
      fields: [
        { name: "username", type: "text", value: BANK.username },
        { name: "password", type: "hidden", value: BANK.password },
        ...websites.map((value) => ({ name: "url", type: "text", value })),
        { name: "url-never", type: "text", value: neverOffered },
      ],
    }),
  );
  vault.lock();
  if (!storage.bytes) throw new Error("vault was not written");
  return storage.bytes;
}

export function vaultBytes(port: number): Uint8Array {
  loadSetupModule();
  const storage = new Memory();
  createVault(storage, PASSWORD, "constrained");
  const vault = Vault.unlock(storage, PASSWORD);
  const personal = vault.personalVault();
  const login = (title: string, username: string, password: string, url: string, extra: object[] = [], website = "url") =>
    vault.addItem(
      personal,
      JSON.stringify({
        type: "login",
        title,
        fields: [
          { name: "username", type: "text", value: username },
          { name: "password", type: "hidden", value: password },
          { name: website, type: "url", value: url },
          ...extra,
        ],
      }),
    );
  login(BANK.title, BANK.username, BANK.password, `http://bank.example:${port}/login`, [
    { name: "totp", type: "totp", value: `otpauth://totp/Bank:alice?secret=${BANK.totp}&issuer=Bank` },
  ]);
  login(MAIL.title, MAIL.username, MAIL.password, `http://mail.example:${port}/`, [], "website");
  for (const member of TEAM) login(member.title, member.username, member.password, `http://team.example:${port}/`);
  for (const member of CROWD) login(member.title, member.username, member.password, `http://crowd.example:${port}/`);
  vault.addItem(
    personal,
    JSON.stringify({
      type: "login",
      title: SSO.title,
      fields: [
        { name: "username", type: "text", value: SSO.username },
        { name: "url", type: "url", value: `http://sso.example:${port}/login` },
      ],
    }),
  );
  vault.addItem(
    personal,
    JSON.stringify({ type: "note", title: "Private note", fields: [{ name: "note", type: "multiline", value: CANARY }] }),
  );
  vault.lock();
  if (!storage.bytes) throw new Error("vault was not written");
  return storage.bytes;
}
