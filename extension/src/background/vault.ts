import { generatePassphrase, generatePassword, passphraseEntropy, passwordEntropy, Vault } from "obsidian-vault";
import type { Candidate, Detail, DetailField, Generated, GeneratorOptions, VaultInfo } from "../shared/messages.ts";
import { loadModule } from "../shared/module.ts";
import { fillsOn, parseSiteUrl } from "../shared/site/site.ts";
import { ByteStore, readSecretKey, readStore, removeSecretKey, removeStore } from "../shared/store.ts";
import { failedUnlock, isUnreadable, type UnlockResult } from "../shared/unlock.ts";

export interface VaultShape {
  needsSecretKey: boolean;
  account: string | null;
}

const EXACT = "url-exact";

interface Summary {
  id: string;
  vault: string;
  title: string;
  type: string;
  username: string | null;
}

interface RawDetail extends Summary {
  fields: DetailField[];
}

let open: { vault: Vault; storage: ByteStore; index: Candidate[]; vaults: VaultInfo[] } | null = null;
let closing: Promise<void> | undefined;
let lockGeneration = 0;
let described: VaultShape | null | undefined;
let damaged = false;
const listeners = new Set<(unlocked: boolean) => void>();

export function onLockChange(listener: (unlocked: boolean) => void): void {
  listeners.add(listener);
}

export function isUnlocked(): boolean {
  return open !== null;
}

export async function hasVault(): Promise<boolean> {
  return (await readStore()) !== null;
}

function field(detail: RawDetail, name: string): DetailField | undefined {
  return detail.fields.find((entry) => entry.name === name);
}

function candidate(detail: RawDetail): Candidate {
  const url = field(detail, "url")?.value ?? null;
  return {
    id: detail.id,
    vault: detail.vault,
    title: detail.title,
    username: field(detail, "username")?.value ?? field(detail, "email")?.value ?? null,
    url,
    host: url ? (parseSiteUrl(url)?.host ?? null) : null,
    port: url ? parseSiteUrl(url)?.port || null : null,
    fills: false,
    exact: field(detail, EXACT)?.value === "true",
    hasPassword: Boolean(field(detail, "password")),
    hasTotp: Boolean(field(detail, "totp")),
  };
}

function rawDetail(vault: Vault, vaultId: string, id: string): RawDetail {
  return JSON.parse(vault.item(vaultId, id));
}

function reindex(): void {
  if (!open) return;
  const { vault } = open;
  const summaries: Summary[] = JSON.parse(vault.search(""));
  open.index = summaries.map((summary) => candidate(rawDetail(vault, summary.vault, summary.id)));
  open.vaults = JSON.parse(vault.vaults());
}

function current() {
  if (!open) throw new Error("locked");
  return open;
}

export async function shape(): Promise<VaultShape | null> {
  if (described !== undefined) return described;
  const bytes = await readStore();
  if (!bytes) {
    described = null;
    return described;
  }
  await loadModule();
  described = JSON.parse(Vault.describe(new ByteStore(bytes))) as VaultShape;
  return described;
}

export function forgetShape(): void {
  described = undefined;
  damaged = false;
}

export async function unreadable(): Promise<boolean> {
  if (damaged) return true;
  try {
    await shape();
  } catch (error) {
    damaged = isUnreadable(error);
  }
  return damaged;
}

function failed(hasSecretKey: boolean, error: unknown): UnlockResult {
  const result = failedUnlock(hasSecretKey, error);
  damaged = result === "unreadable";
  return result;
}

export async function needsSecretKey(): Promise<boolean> {
  if ((await readSecretKey()) !== null) return false;
  try {
    return Boolean((await shape())?.needsSecretKey);
  } catch {
    return false;
  }
}

export async function unlock(password: string): Promise<UnlockResult> {
  if (open) return "unlocked";
  const generation = lockGeneration;
  await closing;
  const bytes = await readStore();
  if (generation !== lockGeneration) return "cancelled";
  if (!bytes) return "wrong-password";
  await loadModule();
  if (generation !== lockGeneration) return "cancelled";
  const storage = new ByteStore(bytes);
  let secretKey: string | null = null;
  try {
    described = JSON.parse(Vault.describe(storage)) as VaultShape;
    if (described.needsSecretKey) {
      secretKey = (await readSecretKey())?.key ?? null;
      if (generation !== lockGeneration) return "cancelled";
      if (!secretKey) return "needs-secret-key";
    }
  } catch (error) {
    return failed(false, error);
  }
  if (open) return "unlocked";
  let vault: Vault;
  try {
    vault = secretKey ? Vault.unlockWithSecretKey(storage, password, secretKey) : Vault.unlock(storage, password);
  } catch (error) {
    return failed(secretKey !== null, error);
  }
  const session = { vault, storage, index: [], vaults: [] };
  open = session;
  reindex();
  await storage.flush();
  if (open !== session) return "cancelled";
  for (const listener of listeners) listener(true);
  return "unlocked";
}

export async function forgetSecretKey(): Promise<void> {
  lock();
  await finishClosing(removeSecretKey);
}

export function lock(): void {
  lockGeneration++;
  if (!open) return;
  closing = open.storage.flush().catch(() => undefined);
  open.vault.lock();
  open = null;
  for (const listener of listeners) listener(false);
}

export function candidates(pageUrl: string | null): Candidate[] {
  return current().index.map((entry) => ({ ...entry, fills: Boolean(entry.url && pageUrl && fillsOn(entry.url, entry.exact, pageUrl)) }));
}

export function find(vaultId: string, id: string, pageUrl: string | null): Candidate | undefined {
  return candidates(pageUrl).find((entry) => entry.vault === vaultId && entry.id === id);
}

export function vaults(): VaultInfo[] {
  return current().vaults;
}

export function personalVault(): string {
  return current().vault.personalVault();
}

export function detail(vaultId: string, id: string, pageUrl: string | null): Detail {
  const { vault, vaults } = current();
  const raw = rawDetail(vault, vaultId, id);
  const entry = find(vaultId, id, pageUrl) ?? candidate(raw);
  return {
    ...entry,
    type: raw.type,
    vaultName: vaults.find((info) => info.id === vaultId)?.name ?? "",
    fields: raw.fields.filter((entry) => entry.name !== EXACT),
  };
}

export function reveal(vaultId: string, id: string, name: string): string {
  return current().vault.reveal(vaultId, id, name);
}

export function totp(vaultId: string, id: string): { code: string; secondsRemaining: number } {
  return JSON.parse(current().vault.totpCode(vaultId, id));
}

export async function addLogin(vaultId: string, title: string, username: string, password: string, url: string): Promise<string> {
  const { vault, storage } = current();
  const fields = [
    username && { name: "username", type: "text", value: username },
    { name: "password", type: "hidden", value: password },
    url && { name: "url", type: "url", value: url },
  ].filter(Boolean);
  const id = vault.addItem(vaultId, JSON.stringify({ type: "login", title, fields }));
  reindex();
  await storage.flush();
  return id;
}

export async function setPassword(vaultId: string, id: string, password: string): Promise<void> {
  const { vault, storage } = current();
  vault.setField(vaultId, id, "password", password);
  reindex();
  await storage.flush();
}

export async function trash(vaultId: string, id: string): Promise<void> {
  const { vault, storage } = current();
  vault.trashItem(vaultId, id);
  reindex();
  await storage.flush();
}

export async function setExact(vaultId: string, id: string, exact: boolean): Promise<void> {
  const { vault, storage } = current();
  vault.setFlag(vaultId, id, EXACT, exact);
  reindex();
  await storage.flush();
}

export async function recordUse(vaultId: string, id: string, fill?: Promise<boolean>): Promise<boolean> {
  const session = open;
  const used = fill ? await fill : true;
  if (used && session && open === session) {
    try {
      session.vault.recordExtensionUse(vaultId, id);
      await session.storage.flush();
    } catch {
      return used;
    }
  }
  return used;
}

export function recent(): string[] {
  return open?.vault.extensionRecent() ?? [];
}

export async function flush(): Promise<void> {
  await (open?.storage.flush() ?? closing);
}

function finishClosing(change: () => Promise<void>): Promise<void> {
  const pending = (closing ?? Promise.resolve()).then(change);
  closing = pending.catch(() => undefined);
  return pending;
}

export async function removeVault(): Promise<void> {
  lock();
  await finishClosing(async () => {
    await removeStore();
    forgetShape();
  });
}

export async function generate(options: GeneratorOptions): Promise<Generated> {
  await loadModule();
  if (options.kind === "passphrase") {
    return {
      value: generatePassphrase(options.words, "-", options.capitalize, options.includeDigit),
      bits: passphraseEntropy(options.words, "-", options.capitalize, options.includeDigit),
    };
  }
  return {
    value: generatePassword(options.length, options.uppercase, options.digits, options.symbols, false),
    bits: passwordEntropy(options.length, options.uppercase, options.digits, options.symbols, false),
  };
}
