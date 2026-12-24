import {
  classifyDeletionExecute,
  classifyDeletionIssue,
  classifyDeletionLookup,
  classifyLegacyDeletionCancel,
  classifyLegacyDeletionSchedule,
  decodeDeletionStatus,
  randomDeletionId,
} from "obsidian-vault";
import {
  type AccountDeletionStatus,
  accountDeletionStatus,
  cancelAccountDeletion,
  type DeletionCore,
  DeletionError,
  type DeletionHost,
  type DeletionRequest,
  type StoredPendingOperation,
  scheduleAccountDeletion,
} from "../shared/deletion.ts";
import { loadModule } from "../shared/module.ts";
import { readPreference, readSecretKey, writePreference } from "../shared/store.ts";
import * as vault from "./vault.ts";

let accountGone = false;

function parse<T>(raw: string): T {
  return JSON.parse(raw) as T;
}

function core(): DeletionCore {
  const open = vault.core();
  return {
    linkedServer: () => open.linkedServer() ?? undefined,
    deletionContext: () => parse(open.deletionContext()),
    randomId: () => randomDeletionId(),
    request: (kind, id, action) => parse<DeletionRequest>(open.deletionRequest(kind, id, action)),
    checkPassword: (password, secretKey) => open.checkDeletionPassword(password, secretKey),
    loginStart: (password, secretKey) => open.deletionLoginStart(password, secretKey),
    loginContinue: (startResponse) => open.deletionLoginContinue(startResponse),
    loginFinish: (finishResponse) => open.deletionLoginFinish(finishResponse),
    clearLogin: () => open.clearDeletionLogin(),
    classifyIssue: (status, body, id, action) => parse(classifyDeletionIssue(status, body, id, action)),
    classifyLookup: (status, body, id, action, expiresAt) =>
      parse(classifyDeletionLookup(status, body, id, action, expiresAt ?? undefined)),
    classifyExecute: (status, body, id, action, expiresAt) =>
      parse(classifyDeletionExecute(status, body, id, action, expiresAt ?? undefined)),
    classifyLegacySchedule: (status, body) => parse(classifyLegacyDeletionSchedule(status, body)),
    classifyLegacyCancel: (status, body) => parse(classifyLegacyDeletionCancel(status, body)),
    decodeStatus: (body) => parse(decodeDeletionStatus(body)),
  };
}

async function loadPending(): Promise<StoredPendingOperation[]> {
  const stored = await readPreference("accountDeletion");
  return Array.isArray(stored) ? (stored as StoredPendingOperation[]) : [];
}

async function savePending(operations: StoredPendingOperation[]): Promise<void> {
  await writePreference("accountDeletion", operations.length ? operations : null);
}

async function exchange(request: DeletionRequest) {
  try {
    const response = await fetch(request.url, {
      method: request.method,
      headers: request.headers,
      body: request.body.length ? Uint8Array.from(request.body) : undefined,
    });
    return { status: response.status, body: new Uint8Array(await response.arrayBuffer()) };
  } catch {
    return null;
  }
}

async function loginExchange(server: string, path: string, body: Uint8Array) {
  try {
    const response = await fetch(`${server.replace(/\/$/, "")}${path}`, {
      method: "POST",
      headers: { "content-type": "application/cbor" },
      body: Uint8Array.from(body),
    });
    return { status: response.status, body: new Uint8Array(await response.arrayBuffer()) };
  } catch {
    return null;
  }
}

function host(epoch: number): DeletionHost {
  return {
    core: core(),
    secretKey: async () => (await readSecretKey())?.key ?? null,
    loadPending,
    savePending,
    exchange,
    loginExchange,
    live: () => vault.isUnlocked() && vault.lockEpoch() === epoch,
  };
}

async function ready(): Promise<DeletionHost> {
  if (!vault.isUnlocked()) throw new DeletionError("locked");
  await loadModule();
  if (!vault.isUnlocked()) throw new DeletionError("locked");
  return host(vault.lockEpoch());
}

function asResult(error: unknown): never {
  if (error instanceof DeletionError) throw error;
  const message = error instanceof Error ? error.message : String(error);
  if (message.includes("wrong-password")) throw new DeletionError("wrong-password");
  if (message.includes("not linked")) throw new DeletionError("invalid", "not linked");
  if (message.includes("locked")) throw new DeletionError("locked");
  throw new DeletionError("invalid", message);
}

export function deletionAccountGone(): boolean {
  return accountGone;
}

export function clearDeletionAccountGone(): void {
  accountGone = false;
}

export async function readAccountDeletion(): Promise<{
  server: string | null;
  account: string | null;
  deletion: AccountDeletionStatus | null;
  accountGone: boolean;
  error: string | null;
}> {
  if (!vault.isUnlocked()) {
    return { server: null, account: null, deletion: null, accountGone, error: null };
  }
  try {
    const current = await ready();
    const server = current.core.linkedServer() ?? null;
    if (!server) return { server: null, account: null, deletion: null, accountGone: false, error: null };
    const context = current.core.deletionContext();
    const deletion = await accountDeletionStatus(current);
    accountGone = false;
    return { server, account: context.account, deletion, accountGone: false, error: null };
  } catch (error) {
    if (error instanceof DeletionError && error.code === "account-gone") {
      accountGone = true;
      return { server: vault.core().linkedServer() ?? null, account: null, deletion: null, accountGone: true, error: null };
    }
    if (error instanceof DeletionError && error.code === "locked") {
      return { server: null, account: null, deletion: null, accountGone, error: null };
    }
    return {
      server: vault.isUnlocked() ? (vault.core().linkedServer() ?? null) : null,
      account: null,
      deletion: null,
      accountGone,
      error: error instanceof DeletionError ? error.code : "invalid",
    };
  }
}

export async function scheduleDeletion(password: string): Promise<AccountDeletionStatus> {
  try {
    const next = await scheduleAccountDeletion(await ready(), password);
    accountGone = false;
    return next;
  } catch (error) {
    if (error instanceof DeletionError && error.code === "account-gone") accountGone = true;
    asResult(error);
  }
}

export async function cancelDeletion(): Promise<AccountDeletionStatus> {
  try {
    const next = await cancelAccountDeletion(await ready());
    accountGone = false;
    return next;
  } catch (error) {
    if (error instanceof DeletionError && error.code === "account-gone") accountGone = true;
    asResult(error);
  }
}

export type { AccountDeletionStatus };
