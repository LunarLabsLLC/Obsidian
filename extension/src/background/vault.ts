import { generatePassphrase, generatePassword, passphraseEntropy, passwordEntropy, Vault } from "obsidian-vault";
import type { Candidate, Detail, DetailField, Generated, GeneratorOptions, VaultInfo } from "../shared/messages.ts";
import { loadModule } from "../shared/module.ts";
import { parseSiteUrl, siteFor } from "../shared/site/site.ts";
import { ByteStore, readSecretKey, readStore, removeSecretKey, removeStore } from "../shared/store.ts";
import { failedUnlock, isUnreadable, type UnlockResult } from "../shared/unlock.ts";

export interface VaultShape {
  needsSecretKey: boolean;
  account: string | null;
}

export interface StoredPasskey {
  vault: string;
  id: string;
  rpId: string;
  credentialId: string;
  username: string | null;
}

export interface PasskeyRegisterInput {
  rpId: string;
  origin: string;
  registrableDomain: string | null;
  challenge: string;
  userHandle: string;
  username: string;
  algorithms: number[];
  exclude?: string[];
  verificationRequired?: boolean;
}

export interface PasskeyRegistration {
  itemId: string;
  credentialId: string;
  clientDataJSON: string;
  attestationObject: string;
  authenticatorData: string;
  publicKeyDer: string;
}

export interface PasskeyAssertInput {
  rpId: string;
  origin: string;
  registrableDomain: string | null;
  challenge: string;
  credentialId: string;
  verificationRequired?: boolean;
}

export interface PasskeyAssertion {
  credentialId: string;
  clientDataJSON: string;
  authenticatorData: string;
  signature: string;
  userHandle: string;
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

let open: {
  vault: Vault;
  storage: ByteStore;
  index: Candidate[];
  vaults: VaultInfo[];
  passkeys: StoredPasskey[];
  epoch: number;
} | null = null;
let closing: Promise<void> | undefined;
let closingWrite: Promise<void> | undefined;
let lockGeneration = 0;
let nextEpoch = 0;
let described: VaultShape | null | undefined;
let damaged = false;
const listeners = new Set<(unlocked: boolean) => void>();

export function onLockChange(listener: (unlocked: boolean) => void): void {
  listeners.add(listener);
}

export function isUnlocked(): boolean {
  return open !== null;
}

export function core(): Vault {
  return current().vault;
}

export function lockEpoch(): number {
  return open?.epoch ?? 0;
}

export async function hasVault(): Promise<boolean> {
  return (await readStore()) !== null;
}

function field(detail: RawDetail, name: string): DetailField | undefined {
  return detail.fields.find((entry) => entry.name === name);
}

function onPage(entry: Candidate, pageUrl: string | null): Candidate {
  const { url, fills } = siteFor(entry.urls, entry.exact, pageUrl);
  const site = url ? parseSiteUrl(url) : null;
  return { ...entry, url, host: site?.host ?? null, port: site?.port || null, fills };
}

function candidate(detail: RawDetail): Candidate {
  const entry = {
    id: detail.id,
    vault: detail.vault,
    title: detail.title,
    username: field(detail, "username")?.value ?? field(detail, "email")?.value ?? null,
    urls: detail.fields.flatMap((entry) => (entry.name === "url" && entry.value !== null ? [entry.value] : [])),
    url: null,
    host: null,
    port: null,
    fills: false,
    exact: field(detail, EXACT)?.value === "true",
    hasPassword: Boolean(field(detail, "password")),
    hasTotp: Boolean(field(detail, "totp")),
  };
  return onPage(entry, null);
}

function rawDetail(vault: Vault, vaultId: string, id: string): RawDetail {
  return JSON.parse(vault.item(vaultId, id));
}

function storedPasskey(detail: RawDetail): StoredPasskey | null {
  if (detail.type !== "passkey") return null;
  const rpId = field(detail, "relying-party")?.value;
  const credentialId = field(detail, "credential-id")?.value;
  if (!rpId || !credentialId) return null;
  return {
    vault: detail.vault,
    id: detail.id,
    rpId,
    credentialId,
    username: field(detail, "username")?.value ?? null,
  };
}

function reindex(): void {
  if (!open) return;
  const { vault } = open;
  const summaries: Summary[] = JSON.parse(vault.search(""));
  const details = summaries.map((summary) => rawDetail(vault, summary.vault, summary.id));
  open.index = details.map(candidate);
  open.passkeys = details.map(storedPasskey).filter((entry): entry is StoredPasskey => entry !== null);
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
  const session = { vault, storage, index: [], vaults: [], passkeys: [], epoch: ++nextEpoch };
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
  closingWrite = open.storage.flush();
  closing = closingWrite.catch(() => undefined);
  open.vault.lock();
  open = null;
  for (const listener of listeners) listener(false);
}

export function candidates(pageUrl: string | null): Candidate[] {
  return current().index.map((entry) => onPage(entry, pageUrl));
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

export function totp(vaultId: string, id: string): { code: string; secondsRemaining: number; period: number } {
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

export function passkeysFor(rpId: string, allow?: readonly string[]): StoredPasskey[] {
  const { passkeys } = current();
  const allowed = allow?.length ? new Set(allow) : null;
  return passkeys.filter((entry) => entry.rpId === rpId && (!allowed || allowed.has(entry.credentialId))).map((entry) => ({ ...entry }));
}

export async function registerPasskey(vaultId: string, request: PasskeyRegisterInput): Promise<PasskeyRegistration> {
  const { vault, storage } = current();
  const result = JSON.parse(vault.registerPasskey(vaultId, JSON.stringify(request))) as PasskeyRegistration;
  reindex();
  await storage.flush();
  return result;
}

export async function assertPasskey(vaultId: string, id: string, request: PasskeyAssertInput): Promise<PasskeyAssertion> {
  const { vault, storage } = current();
  const result = JSON.parse(vault.assertPasskey(vaultId, id, JSON.stringify(request))) as PasskeyAssertion;
  await storage.flush();
  return result;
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

export async function flushForCopy(): Promise<void> {
  await (open?.storage.flush() ?? closingWrite);
  await closing;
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
    closingWrite = undefined;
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
