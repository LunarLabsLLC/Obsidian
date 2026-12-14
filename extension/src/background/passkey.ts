import type { VaultInfo } from "../shared/messages.ts";
import { isIpAddress, registrableDomain } from "../shared/site/site.ts";
import type { PasskeyAssertion, PasskeyRegistration, StoredPasskey } from "./vault.ts";
import * as vault from "./vault.ts";

export type { PasskeyAssertion, PasskeyRegistration };

export interface PasskeyOrigin {
  origin: string;
  rpId: string;
  registrableDomain: string | null;
}

export type PasskeyErrorCode =
  | "invalid-request"
  | "origin-not-allowed"
  | "locked"
  | "no-credentials"
  | "denied"
  | "cancelled"
  | "unsupported-algorithm"
  | "verification-required"
  | "excluded"
  | "not-allowed"
  | "failed";

export type PasskeyCancelReason = "navigation" | "document-replaced" | "tab-closed" | "vault-locked" | "superseded" | "timeout";

export type PasskeyResult<T> =
  | { ok: true; value: T }
  | { ok: false; error: Exclude<PasskeyErrorCode, "cancelled"> }
  | { ok: false; error: "cancelled"; reason: PasskeyCancelReason };

export interface PasskeyBinding {
  tabId: number;
  frameId: number;
  documentId: string | null;
  origin: string;
  vaultEpoch: number;
}

export interface PasskeyFrameBinding {
  tabId: number;
  frameId: number;
  documentId: string | null;
  origin: string;
}

export interface PasskeyRegisterRequest {
  rpId?: string;
  challenge: string;
  userHandle: string;
  username: string;
  algorithms: number[];
  exclude?: string[];
  verificationRequired?: boolean;
}

export interface PasskeyAssertRequest {
  rpId?: string;
  challenge: string;
  allowCredentials?: string[];
  verificationRequired?: boolean;
}

export interface PasskeyCandidate {
  vault: string;
  id: string;
  username: string | null;
}

export type PendingCeremonyView =
  | {
      id: string;
      kind: "register";
      rpId: string;
      origin: string;
      tabId: number;
      frameId: number;
      username: string;
      vaults: VaultInfo[];
      defaultVault: string;
    }
  | {
      id: string;
      kind: "assert";
      rpId: string;
      origin: string;
      tabId: number;
      frameId: number;
      credentials: PasskeyCandidate[];
    };

export type StartCeremonyResult<T> =
  | { ok: true; id: string; binding: PasskeyBinding; result: Promise<PasskeyResult<T>> }
  | { ok: false; error: Exclude<PasskeyErrorCode, "cancelled"> };

export interface ApprovalDecision {
  vaultId?: string;
  itemId?: string;
}

export type ApprovalOutcome = { ok: true } | { ok: false; error: PasskeyErrorCode };

interface NormalizedRegister {
  challenge: string;
  userHandle: string;
  username: string;
  algorithms: number[];
  exclude: string[];
  verificationRequired: boolean;
}

interface NormalizedAssert {
  challenge: string;
  allowCredentials: string[];
  verificationRequired: boolean;
}

type PendingCeremony =
  | {
      id: string;
      kind: "register";
      binding: PasskeyBinding;
      resolvedOrigin: PasskeyOrigin;
      request: NormalizedRegister | null;
      matches: StoredPasskey[];
      state: "pending" | "executing" | "settled";
      cancelled: PasskeyCancelReason | null;
      resolve: (result: PasskeyResult<PasskeyRegistration>) => void;
      timer: ReturnType<typeof setTimeout>;
    }
  | {
      id: string;
      kind: "assert";
      binding: PasskeyBinding;
      resolvedOrigin: PasskeyOrigin;
      request: NormalizedAssert | null;
      matches: StoredPasskey[];
      state: "pending" | "executing" | "settled";
      cancelled: PasskeyCancelReason | null;
      resolve: (result: PasskeyResult<PasskeyAssertion>) => void;
      timer: ReturnType<typeof setTimeout>;
    };

const CEREMONY_TIMEOUT_MS = 5 * 60 * 1000;
const MAX_CHALLENGE_BYTES = 4096;
const MAX_USER_HANDLE_BYTES = 64;
const MAX_CREDENTIAL_ID_BYTES = 1023;
const MAX_USERNAME_LEN = 4096;
const MAX_RP_ID_LEN = 253;
const MAX_ALGORITHMS = 64;
const MAX_CREDENTIAL_LIST = 256;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

const pending = new Map<string, PendingCeremony>();
const topDocuments = new Map<number, { documentId: string | null; origin: string }>();
const pendingListeners = new Set<(items: PendingCeremonyView[]) => void>();

const within = (name: string, parent: string) => name === parent || name.endsWith(`.${parent}`);

export function passkeyOrigin(sender: chrome.runtime.MessageSender, rpId?: string): PasskeyOrigin | null {
  if (!sender.origin || sender.origin === "null" || !sender.url) return null;
  let url: URL;
  try {
    url = new URL(sender.origin);
    if (url.origin !== sender.origin || new URL(sender.url).origin !== sender.origin) return null;
  } catch {
    return null;
  }
  const host = url.hostname;
  if (!host || isIpAddress(host)) return null;
  if (url.protocol !== "https:" && !(url.protocol === "http:" && within(host, "localhost"))) return null;
  const site = registrableDomain(host);
  const id = rpId ?? host;
  if (id !== host && !(site && within(host, id) && within(id, site))) return null;
  return { origin: sender.origin, rpId: id, registrableDomain: site };
}

function randomId(): string {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isBase64Url(value: unknown, maxBytes: number): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 === 1) return false;
  if (!BASE64URL.test(value)) return false;
  const bytes = Math.floor((value.length * 3) / 4);
  return bytes >= 1 && bytes <= maxBytes;
}

function parseCredentialList(value: unknown): string[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_CREDENTIAL_LIST) return null;
  const list: string[] = [];
  for (const item of value) {
    if (!isBase64Url(item, MAX_CREDENTIAL_ID_BYTES)) return null;
    list.push(item);
  }
  return list;
}

function parseAlgorithms(value: unknown): number[] | null {
  if (!Array.isArray(value) || value.length > MAX_ALGORITHMS) return null;
  const list: number[] = [];
  for (const item of value) {
    if (typeof item !== "number" || !Number.isSafeInteger(item)) return null;
    list.push(item);
  }
  return list;
}

function parseRegisterRequest(raw: Record<string, unknown>): NormalizedRegister | null {
  if (!isBase64Url(raw.challenge, MAX_CHALLENGE_BYTES)) return null;
  if (!isBase64Url(raw.userHandle, MAX_USER_HANDLE_BYTES)) return null;
  if (typeof raw.username !== "string" || raw.username.length > MAX_USERNAME_LEN) return null;
  const algorithms = parseAlgorithms(raw.algorithms);
  if (!algorithms) return null;
  const exclude = parseCredentialList(raw.exclude);
  if (!exclude) return null;
  if (raw.verificationRequired !== undefined && typeof raw.verificationRequired !== "boolean") return null;
  return {
    challenge: raw.challenge,
    userHandle: raw.userHandle,
    username: raw.username,
    algorithms,
    exclude,
    verificationRequired: raw.verificationRequired === true,
  };
}

function parseAssertRequest(raw: Record<string, unknown>): NormalizedAssert | null {
  if (!isBase64Url(raw.challenge, MAX_CHALLENGE_BYTES)) return null;
  const allowCredentials = parseCredentialList(raw.allowCredentials);
  if (!allowCredentials) return null;
  if (raw.verificationRequired !== undefined && typeof raw.verificationRequired !== "boolean") return null;
  return {
    challenge: raw.challenge,
    allowCredentials,
    verificationRequired: raw.verificationRequired === true,
  };
}

function senderFrame(sender: chrome.runtime.MessageSender): { tabId: number; frameId: number; documentId: string | null } | null {
  const runtimeId = typeof chrome !== "undefined" ? chrome.runtime?.id : undefined;
  if (runtimeId && sender.id !== runtimeId) return null;
  const tabId = sender.tab?.id;
  const frameId = sender.frameId;
  if (typeof tabId !== "number" || !Number.isInteger(tabId) || tabId < 0) return null;
  if (typeof frameId !== "number" || !Number.isInteger(frameId) || frameId < 0) return null;
  const documentId = typeof sender.documentId === "string" && sender.documentId.length > 0 ? sender.documentId : null;
  return { tabId, frameId, documentId };
}

function validateOrigin(
  sender: chrome.runtime.MessageSender,
  raw: Record<string, unknown>,
):
  | { ok: true; frame: { tabId: number; frameId: number; documentId: string | null }; origin: PasskeyOrigin }
  | { ok: false; error: "invalid-request" | "origin-not-allowed" } {
  const rpId = raw.rpId;
  if (rpId !== undefined && (typeof rpId !== "string" || rpId.length > MAX_RP_ID_LEN)) {
    return { ok: false, error: "invalid-request" };
  }
  const frame = senderFrame(sender);
  if (!frame) return { ok: false, error: "origin-not-allowed" };
  const origin = passkeyOrigin(sender, rpId);
  if (!origin) return { ok: false, error: "origin-not-allowed" };
  return { ok: true, frame, origin };
}

function scrub(entry: PendingCeremony): void {
  entry.request = null;
  entry.matches = [];
  clearTimeout(entry.timer);
}

function viewOf(entry: PendingCeremony): PendingCeremonyView | null {
  if (entry.state !== "pending" || entry.cancelled !== null) return null;
  if (!vault.isUnlocked() || vault.lockEpoch() !== entry.binding.vaultEpoch) return null;
  if (entry.kind === "register") {
    if (!entry.request) return null;
    return {
      id: entry.id,
      kind: "register",
      rpId: entry.resolvedOrigin.rpId,
      origin: entry.resolvedOrigin.origin,
      tabId: entry.binding.tabId,
      frameId: entry.binding.frameId,
      username: entry.request.username,
      vaults: vault.vaults(),
      defaultVault: vault.personalVault(),
    };
  }
  return {
    id: entry.id,
    kind: "assert",
    rpId: entry.resolvedOrigin.rpId,
    origin: entry.resolvedOrigin.origin,
    tabId: entry.binding.tabId,
    frameId: entry.binding.frameId,
    credentials: entry.matches.map(({ vault: vaultId, id, username }) => ({ vault: vaultId, id, username })),
  };
}

function notifyPending(): void {
  if (!pendingListeners.size) return;
  const snapshot = listPending();
  for (const listener of pendingListeners) listener(snapshot);
}

function cancelEntry(entry: PendingCeremony, reason: PasskeyCancelReason): boolean {
  if (entry.state === "settled") return false;
  entry.cancelled = reason;
  entry.state = "settled";
  scrub(entry);
  pending.delete(entry.id);
  entry.resolve({ ok: false, error: "cancelled", reason });
  return true;
}

function cancelMatching(predicate: (entry: PendingCeremony) => boolean, reason: PasskeyCancelReason): void {
  let changed = false;
  for (const entry of [...pending.values()]) {
    if (predicate(entry) && cancelEntry(entry, reason)) changed = true;
  }
  if (changed) notifyPending();
}

function mapWasmError(error: unknown): Exclude<PasskeyErrorCode, "cancelled"> {
  const message = error instanceof Error ? error.message : "";
  switch (message) {
    case "locked":
      return "locked";
    case "the passkey request is invalid":
      return "invalid-request";
    case "this origin cannot use this relying party id":
      return "origin-not-allowed";
    case "the site accepts no signature algorithm that Obsidian supports":
      return "unsupported-algorithm";
    case "the site requires user verification, which was not done":
      return "verification-required";
    case "a passkey for this site and account already exists":
      return "excluded";
    case "this passkey does not match the request":
      return "not-allowed";
    default:
      return "failed";
  }
}

function sameFrameBinding(binding: PasskeyBinding, expected: PasskeyFrameBinding): boolean {
  return (
    binding.tabId === expected.tabId &&
    binding.frameId === expected.frameId &&
    binding.documentId === expected.documentId &&
    binding.origin === expected.origin
  );
}

export function startRegistration(sender: chrome.runtime.MessageSender, request: unknown): StartCeremonyResult<PasskeyRegistration> {
  if (!isRecord(request)) return { ok: false, error: "invalid-request" };
  const validated = validateOrigin(sender, request);
  if (!validated.ok) return validated;
  const parsed = parseRegisterRequest(request);
  if (!parsed) return { ok: false, error: "invalid-request" };
  if (!vault.isUnlocked()) return { ok: false, error: "locked" };
  const epoch = vault.lockEpoch();
  if (epoch <= 0) return { ok: false, error: "locked" };

  cancelMatching(
    (entry) => entry.binding.tabId === validated.frame.tabId && entry.binding.frameId === validated.frame.frameId,
    "superseded",
  );

  const id = randomId();
  const binding: PasskeyBinding = {
    tabId: validated.frame.tabId,
    frameId: validated.frame.frameId,
    documentId: validated.frame.documentId,
    origin: validated.origin.origin,
    vaultEpoch: epoch,
  };
  let resolveResult!: (result: PasskeyResult<PasskeyRegistration>) => void;
  const result = new Promise<PasskeyResult<PasskeyRegistration>>((resolve) => {
    resolveResult = resolve;
  });
  const entry: PendingCeremony = {
    id,
    kind: "register",
    binding,
    resolvedOrigin: validated.origin,
    request: parsed,
    matches: [],
    state: "pending",
    cancelled: null,
    resolve: resolveResult,
    timer: setTimeout(() => {
      if (cancelEntry(entry, "timeout")) notifyPending();
    }, CEREMONY_TIMEOUT_MS),
  };
  pending.set(id, entry);
  notifyPending();
  return { ok: true, id, binding: { ...binding }, result };
}

export function startAssertion(sender: chrome.runtime.MessageSender, request: unknown): StartCeremonyResult<PasskeyAssertion> {
  if (!isRecord(request)) return { ok: false, error: "invalid-request" };
  const validated = validateOrigin(sender, request);
  if (!validated.ok) return validated;
  const parsed = parseAssertRequest(request);
  if (!parsed) return { ok: false, error: "invalid-request" };
  if (!vault.isUnlocked()) return { ok: false, error: "locked" };
  const epoch = vault.lockEpoch();
  if (epoch <= 0) return { ok: false, error: "locked" };

  const matches = vault.passkeysFor(validated.origin.rpId, parsed.allowCredentials);
  if (matches.length === 0) return { ok: false, error: "no-credentials" };

  cancelMatching(
    (entry) => entry.binding.tabId === validated.frame.tabId && entry.binding.frameId === validated.frame.frameId,
    "superseded",
  );

  const id = randomId();
  const binding: PasskeyBinding = {
    tabId: validated.frame.tabId,
    frameId: validated.frame.frameId,
    documentId: validated.frame.documentId,
    origin: validated.origin.origin,
    vaultEpoch: epoch,
  };
  let resolveResult!: (result: PasskeyResult<PasskeyAssertion>) => void;
  const result = new Promise<PasskeyResult<PasskeyAssertion>>((resolve) => {
    resolveResult = resolve;
  });
  const entry: PendingCeremony = {
    id,
    kind: "assert",
    binding,
    resolvedOrigin: validated.origin,
    request: parsed,
    matches,
    state: "pending",
    cancelled: null,
    resolve: resolveResult,
    timer: setTimeout(() => {
      if (cancelEntry(entry, "timeout")) notifyPending();
    }, CEREMONY_TIMEOUT_MS),
  };
  pending.set(id, entry);
  notifyPending();
  return { ok: true, id, binding: { ...binding }, result };
}

export async function approve(id: string, decision?: ApprovalDecision, expectedBinding?: PasskeyFrameBinding): Promise<ApprovalOutcome> {
  const entry = pending.get(id);
  if (entry?.state !== "pending" || entry.cancelled !== null) {
    return { ok: false, error: "cancelled" };
  }
  if (expectedBinding && !sameFrameBinding(entry.binding, expectedBinding)) {
    cancelEntry(entry, "document-replaced");
    notifyPending();
    return { ok: false, error: "cancelled" };
  }
  if (!vault.isUnlocked() || vault.lockEpoch() !== entry.binding.vaultEpoch) {
    cancelEntry(entry, "vault-locked");
    notifyPending();
    return { ok: false, error: "locked" };
  }

  if (entry.kind === "register") {
    const request = entry.request;
    if (!request) {
      cancelEntry(entry, "vault-locked");
      notifyPending();
      return { ok: false, error: "cancelled" };
    }
    const targetVault = decision?.vaultId ?? vault.personalVault();
    if (!vault.vaults().some((info) => info.id === targetVault)) {
      return { ok: false, error: "invalid-request" };
    }
    entry.state = "executing";
    scrub(entry);
    notifyPending();
    try {
      const registration = await vault.registerPasskey(targetVault, {
        rpId: entry.resolvedOrigin.rpId,
        origin: entry.resolvedOrigin.origin,
        challenge: request.challenge,
        userHandle: request.userHandle,
        username: request.username,
        algorithms: request.algorithms,
        exclude: request.exclude,
        verificationRequired: request.verificationRequired,
      });
      if (entry.cancelled !== null) {
        return { ok: false, error: "cancelled" };
      }
      if (!vault.isUnlocked() || vault.lockEpoch() !== entry.binding.vaultEpoch) {
        cancelEntry(entry, "vault-locked");
        notifyPending();
        return { ok: false, error: "locked" };
      }
      entry.state = "settled";
      pending.delete(entry.id);
      entry.resolve({ ok: true, value: registration });
      return { ok: true };
    } catch (error) {
      if (entry.cancelled !== null) {
        return { ok: false, error: "cancelled" };
      }
      const code = mapWasmError(error);
      entry.state = "settled";
      pending.delete(entry.id);
      entry.resolve({ ok: false, error: code });
      return { ok: false, error: code };
    }
  }

  const request = entry.request;
  if (!request) {
    cancelEntry(entry, "vault-locked");
    notifyPending();
    return { ok: false, error: "cancelled" };
  }
  let chosen: StoredPasskey | undefined;
  if (decision?.vaultId !== undefined || decision?.itemId !== undefined) {
    chosen = entry.matches.find((match) => match.vault === decision.vaultId && match.id === decision.itemId);
    if (!chosen) return { ok: false, error: "not-allowed" };
  } else if (entry.matches.length === 1) {
    chosen = entry.matches[0];
  } else {
    return { ok: false, error: "invalid-request" };
  }
  entry.state = "executing";
  scrub(entry);
  notifyPending();
  try {
    const assertion = await vault.assertPasskey(chosen.vault, chosen.id, {
      rpId: entry.resolvedOrigin.rpId,
      origin: entry.resolvedOrigin.origin,
      challenge: request.challenge,
      credentialId: chosen.credentialId,
      verificationRequired: request.verificationRequired,
    });
    if (entry.cancelled !== null) {
      return { ok: false, error: "cancelled" };
    }
    if (!vault.isUnlocked() || vault.lockEpoch() !== entry.binding.vaultEpoch) {
      cancelEntry(entry, "vault-locked");
      notifyPending();
      return { ok: false, error: "locked" };
    }
    entry.state = "settled";
    pending.delete(entry.id);
    entry.resolve({ ok: true, value: assertion });
    return { ok: true };
  } catch (error) {
    if (entry.cancelled !== null) {
      return { ok: false, error: "cancelled" };
    }
    const code = mapWasmError(error);
    entry.state = "settled";
    pending.delete(entry.id);
    entry.resolve({ ok: false, error: code });
    return { ok: false, error: code };
  }
}

export function deny(id: string): boolean {
  const entry = pending.get(id);
  if (entry?.state !== "pending" || entry.cancelled !== null) return false;
  entry.state = "settled";
  scrub(entry);
  pending.delete(entry.id);
  entry.resolve({ ok: false, error: "denied" });
  notifyPending();
  return true;
}

export function getPending(id: string): PendingCeremonyView | null {
  const entry = pending.get(id);
  return entry ? viewOf(entry) : null;
}

export function listPending(): PendingCeremonyView[] {
  const views: PendingCeremonyView[] = [];
  for (const entry of pending.values()) {
    const view = viewOf(entry);
    if (view) views.push(view);
  }
  return views;
}

export function onPendingChange(listener: (items: PendingCeremonyView[]) => void): () => void {
  pendingListeners.add(listener);
  return () => {
    pendingListeners.delete(listener);
  };
}

export function documentArrived(tabId: number, frameId: number, documentId: string | null, origin: string): void {
  if (frameId === 0) {
    const previous = topDocuments.get(tabId);
    const sameTop =
      previous !== undefined &&
      previous.documentId !== null &&
      documentId !== null &&
      previous.documentId === documentId &&
      previous.origin === origin;
    topDocuments.set(tabId, { documentId, origin });
    if (sameTop) return;
    cancelMatching((entry) => {
      if (entry.binding.tabId !== tabId) return false;
      if (
        entry.binding.frameId === 0 &&
        entry.binding.documentId !== null &&
        documentId !== null &&
        entry.binding.documentId === documentId &&
        entry.binding.origin === origin
      ) {
        return false;
      }
      return true;
    }, "document-replaced");
    return;
  }
  cancelMatching((entry) => {
    if (entry.binding.tabId !== tabId || entry.binding.frameId !== frameId) return false;
    if (
      entry.binding.documentId !== null &&
      documentId !== null &&
      entry.binding.documentId === documentId &&
      entry.binding.origin === origin
    ) {
      return false;
    }
    return true;
  }, "document-replaced");
}

export function cancelFrame(tabId: number, frameId: number, reason: PasskeyCancelReason = "navigation"): void {
  if (frameId === 0) {
    topDocuments.delete(tabId);
    cancelMatching((entry) => entry.binding.tabId === tabId, reason);
    return;
  }
  cancelMatching((entry) => entry.binding.tabId === tabId && entry.binding.frameId === frameId, reason);
}

export function cancelTab(tabId: number, reason: PasskeyCancelReason = "tab-closed"): void {
  topDocuments.delete(tabId);
  cancelMatching((entry) => entry.binding.tabId === tabId, reason);
}

export function cancelOnLock(): void {
  topDocuments.clear();
  cancelMatching(() => true, "vault-locked");
}
