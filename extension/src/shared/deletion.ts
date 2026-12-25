export type DeletionAction = "schedule" | "cancel";

export interface PendingDeletionOperation {
  id: string;
  action: DeletionAction;
  expiresAt: number | null;
  legacyUnknown: boolean;
}

export interface DeletionResolution {
  action: DeletionAction;
  outcome: string;
  dueAt: number | null;
}

export interface AccountDeletionStatus {
  dueAt: number | null;
  blockingOrgs: string[];
  pending: PendingDeletionOperation | null;
  resolved: DeletionResolution | null;
}

export interface DeletionContext {
  server: string;
  account: string;
  device: string;
}

export interface StoredPendingOperation {
  id: string;
  account: string;
  device: string;
  server: string;
  action: DeletionAction;
  expiresAt: number | null;
  executeSent: boolean;
  legacyUnknown: boolean;
}

export interface DeletionRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: number[];
}

export interface DeletionReply {
  status: number;
  body: Uint8Array;
}

export interface DeletionOperationReceipt {
  id: string;
  state: "open" | "settled" | "refused";
  action: DeletionAction;
  dueAt: number | null;
  refusal: string | null;
  expiresAt: number;
}

export interface DeletionCore {
  linkedServer(): string | undefined;
  deletionContext(): DeletionContext;
  randomId(): Uint8Array;
  request(kind: string, id?: Uint8Array, action?: DeletionAction): DeletionRequest;
  checkPassword(password: string, secretKey: string): void;
  loginStart(password: string, secretKey: string): Uint8Array;
  loginContinue(startResponse: Uint8Array): Uint8Array;
  loginFinish(finishResponse: Uint8Array): void;
  clearLogin(): void;
  classifyIssue(
    status: number,
    body: Uint8Array,
    id: Uint8Array,
    action: DeletionAction,
  ): { kind: string; operation?: DeletionOperationReceipt };
  classifyLookup(
    status: number,
    body: Uint8Array,
    id: Uint8Array,
    action: DeletionAction,
    expiresAt: number | null,
  ): { kind: string; operation?: DeletionOperationReceipt };
  classifyExecute(
    status: number,
    body: Uint8Array,
    id: Uint8Array,
    action: DeletionAction,
    expiresAt: number | null,
  ): { kind: string; operation?: DeletionOperationReceipt };
  classifyLegacySchedule(status: number, body: Uint8Array): { kind: string; dueAt?: number; blockingOrgs?: string[] };
  classifyLegacyCancel(status: number, body: Uint8Array): { kind: string };
  decodeStatus(body: Uint8Array): { dueAt: number | null; blockingOrgs: string[] };
}

export interface DeletionHost {
  core: DeletionCore;
  secretKey(): Promise<string | null>;
  loadPending(): Promise<StoredPendingOperation[]>;
  savePending(operations: StoredPendingOperation[]): Promise<void>;
  exchange(request: DeletionRequest): Promise<DeletionReply | null>;
  loginExchange(server: string, path: string, body: Uint8Array): Promise<DeletionReply | null>;
  live(): boolean;
}

export class DeletionError extends Error {
  code: string;
  constructor(code: string, message = code) {
    super(message);
    this.code = code;
  }
}

const DAY_SECS = 86_400;

export function formatDeletionDate(unixSecs: number): string {
  return new Intl.DateTimeFormat("en-GB", {
    day: "numeric",
    month: "short",
    year: "numeric",
    timeZone: "UTC",
  }).format(new Date(unixSecs * 1000));
}

export function deletionTargetDate(nowSecs = Math.floor(Date.now() / 1000)): string {
  return formatDeletionDate(nowSecs + 7 * DAY_SECS);
}

export function serverHost(server: string): string {
  try {
    return new URL(server).host;
  } catch {
    return server;
  }
}

export function hexId(bytes: Uint8Array): string {
  return [...bytes].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function idBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]{32}$/.test(hex)) throw new DeletionError("invalid");
  const bytes = new Uint8Array(16);
  for (let i = 0; i < 16; i++) bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function pendingView(op: StoredPendingOperation): PendingDeletionOperation {
  return { id: op.id, action: op.action, expiresAt: op.expiresAt, legacyUnknown: op.legacyUnknown };
}

function latestFor(operations: StoredPendingOperation[], context: DeletionContext): StoredPendingOperation | undefined {
  return [...operations]
    .reverse()
    .find((entry) => entry.account === context.account && entry.device === context.device && entry.server === context.server);
}

function upsert(operations: StoredPendingOperation[], operation: StoredPendingOperation): StoredPendingOperation[] {
  const next = operations.filter(
    (entry) =>
      !(
        entry.id === operation.id &&
        entry.account === operation.account &&
        entry.device === operation.device &&
        entry.server === operation.server
      ),
  );
  next.push(operation);
  return next;
}

function removeId(operations: StoredPendingOperation[], id: string): StoredPendingOperation[] {
  return operations.filter((entry) => entry.id !== id);
}

function clearContext(operations: StoredPendingOperation[], context: DeletionContext): StoredPendingOperation[] {
  return operations.filter(
    (entry) => !(entry.account === context.account && entry.device === context.device && entry.server === context.server),
  );
}

function refusalOutcome(refusal: string | null): string {
  if (refusal === "expired" || refusal === "superseded" || refusal === "blocked") return refusal;
  return "refused";
}

function requireLive(host: DeletionHost): void {
  if (!host.live()) throw new DeletionError("locked");
}

async function exchange(host: DeletionHost, request: DeletionRequest): Promise<DeletionReply | null> {
  requireLive(host);
  const reply = await host.exchange(request);
  requireLive(host);
  return reply;
}

async function fetchStatus(host: DeletionHost): Promise<{ dueAt: number | null; blockingOrgs: string[] }> {
  const reply = await exchange(host, host.core.request("status"));
  if (!reply) throw new DeletionError("unreachable");
  if (reply.status === 410) {
    const gone = host.core.classifyLegacyCancel(reply.status, reply.body);
    if (gone.kind === "account-gone") throw new DeletionError("account-gone");
  }
  if (reply.status < 200 || reply.status >= 300) throw new DeletionError(reply.status === 503 ? "sync-unavailable" : "invalid");
  try {
    return host.core.decodeStatus(reply.body);
  } catch {
    throw new DeletionError("invalid", "the server sent a malformed reply");
  }
}

async function finishPending(
  host: DeletionHost,
  operations: StoredPendingOperation[],
  context: DeletionContext,
  op: StoredPendingOperation,
  receipt: DeletionOperationReceipt,
): Promise<{ operations: StoredPendingOperation[]; resolved: DeletionResolution | null }> {
  if (receipt.state === "open") return { operations, resolved: null };
  if (receipt.state === "settled") {
    const next = op.action === "cancel" ? clearContext(operations, context) : removeId(operations, op.id);
    await host.savePending(next);
    return { operations: next, resolved: { action: op.action, outcome: "settled", dueAt: receipt.dueAt } };
  }
  const next = removeId(operations, op.id);
  await host.savePending(next);
  return { operations: next, resolved: { action: op.action, outcome: refusalOutcome(receipt.refusal), dueAt: null } };
}

type PendingStep =
  | { kind: "none" }
  | { kind: "resolved"; resolved: DeletionResolution }
  | { kind: "open"; op: StoredPendingOperation }
  | { kind: "unknown"; op: StoredPendingOperation };

async function resolvePending(host: DeletionHost, context: DeletionContext, clearUnexecutedOpen: boolean): Promise<PendingStep> {
  let operations = await host.loadPending();
  let lastResolved: DeletionResolution | null = null;
  for (;;) {
    requireLive(host);
    const op = latestFor(operations, context);
    if (!op) return lastResolved ? { kind: "resolved", resolved: lastResolved } : { kind: "none" };
    if (op.legacyUnknown) return { kind: "open", op };
    if (op.expiresAt != null) {
      const reply = await exchange(host, host.core.request("lookup", idBytes(op.id)));
      if (!reply) return { kind: "unknown", op };
      const outcome = host.core.classifyLookup(reply.status, reply.body, idBytes(op.id), op.action, op.expiresAt);
      if (outcome.kind === "account-gone") {
        await host.savePending(clearContext(operations, context));
        throw new DeletionError("account-gone");
      }
      if (outcome.kind === "not-found") {
        operations = removeId(operations, op.id);
        await host.savePending(operations);
        lastResolved = { action: op.action, outcome: "missing", dueAt: null };
        continue;
      }
      if (outcome.kind !== "operation" || !outcome.operation) return { kind: "unknown", op };
      const finished = await finishPending(host, operations, context, op, outcome.operation);
      operations = finished.operations;
      if (finished.resolved) lastResolved = finished.resolved;
      else if (clearUnexecutedOpen && !op.executeSent) {
        operations = removeId(operations, op.id);
        await host.savePending(operations);
      } else return { kind: "open", op };
    } else {
      const reply = await exchange(host, host.core.request("issue", idBytes(op.id), op.action));
      if (!reply) return { kind: "unknown", op };
      const outcome = host.core.classifyIssue(reply.status, reply.body, idBytes(op.id), op.action);
      if (outcome.kind === "account-gone") {
        await host.savePending(clearContext(operations, context));
        throw new DeletionError("account-gone");
      }
      if (outcome.kind === "unsupported") {
        operations = removeId(operations, op.id);
        await host.savePending(operations);
        continue;
      }
      if (outcome.kind !== "operation" || !outcome.operation) return { kind: "unknown", op };
      op.expiresAt = outcome.operation.expiresAt;
      const finished = await finishPending(host, operations, context, op, outcome.operation);
      operations = finished.operations;
      if (finished.resolved) lastResolved = finished.resolved;
      else if (clearUnexecutedOpen && !op.executeSent) {
        operations = removeId(operations, op.id);
        await host.savePending(operations);
      } else {
        operations = upsert(operations, op);
        await host.savePending(operations);
        return { kind: "open", op };
      }
    }
  }
}

async function recordLegacyUnknown(host: DeletionHost, context: DeletionContext, action: DeletionAction): Promise<AccountDeletionStatus> {
  const op: StoredPendingOperation = {
    id: hexId(host.core.randomId()),
    account: context.account,
    device: context.device,
    server: context.server,
    action,
    expiresAt: null,
    executeSent: true,
    legacyUnknown: true,
  };
  await host.savePending(upsert(await host.loadPending(), op));
  return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
}

async function issueOperation(
  host: DeletionHost,
  context: DeletionContext,
  action: DeletionAction,
): Promise<{ op: StoredPendingOperation; receipt: DeletionOperationReceipt | null } | null> {
  const op: StoredPendingOperation = {
    id: hexId(host.core.randomId()),
    account: context.account,
    device: context.device,
    server: context.server,
    action,
    expiresAt: null,
    executeSent: false,
    legacyUnknown: false,
  };
  await host.savePending(upsert(await host.loadPending(), op));
  const reply = await exchange(host, host.core.request("issue", idBytes(op.id), action));
  if (!reply) return { op, receipt: null };
  const outcome = host.core.classifyIssue(reply.status, reply.body, idBytes(op.id), action);
  if (outcome.kind === "unsupported") {
    await host.savePending(removeId(await host.loadPending(), op.id));
    return null;
  }
  if (outcome.kind === "account-gone") {
    await host.savePending(clearContext(await host.loadPending(), context));
    throw new DeletionError("account-gone");
  }
  if (outcome.kind !== "operation" || !outcome.operation) return { op, receipt: null };
  op.expiresAt = outcome.operation.expiresAt;
  if (outcome.operation.state === "open") {
    await host.savePending(upsert(await host.loadPending(), op));
    return { op, receipt: null };
  }
  return { op, receipt: outcome.operation };
}

async function login(host: DeletionHost, password: string): Promise<void> {
  const secretKey = await host.secretKey();
  if (!secretKey) throw new DeletionError("needs-secret-key");
  host.core.checkPassword(password, secretKey);
  const start = host.core.loginStart(password, secretKey);
  const started = await host.loginExchange(host.core.deletionContext().server, "/v1/auth/opaque/login/start", start);
  requireLive(host);
  if (!started) {
    host.core.clearLogin();
    throw new DeletionError("unreachable");
  }
  if (started.status === 401 || started.status === 403) {
    host.core.clearLogin();
    throw new DeletionError("wrong-password");
  }
  if (started.status < 200 || started.status >= 300) {
    host.core.clearLogin();
    throw new DeletionError(started.status === 503 ? "sync-unavailable" : "invalid");
  }
  let finish: Uint8Array;
  try {
    finish = host.core.loginContinue(started.body);
  } catch (error) {
    host.core.clearLogin();
    throw error instanceof Error && error.message.includes("wrong-password")
      ? new DeletionError("wrong-password")
      : new DeletionError("invalid");
  }
  const finished = await host.loginExchange(host.core.deletionContext().server, "/v1/auth/opaque/login/finish", finish);
  requireLive(host);
  if (!finished) {
    host.core.clearLogin();
    throw new DeletionError("unreachable");
  }
  if (finished.status === 401 || finished.status === 403) {
    host.core.clearLogin();
    throw new DeletionError("wrong-password");
  }
  if (finished.status < 200 || finished.status >= 300) {
    host.core.clearLogin();
    throw new DeletionError(finished.status === 503 ? "sync-unavailable" : "invalid");
  }
  try {
    host.core.loginFinish(finished.body);
  } catch {
    host.core.clearLogin();
    throw new DeletionError("invalid");
  }
}

async function finishSchedule(
  host: DeletionHost,
  context: DeletionContext,
  op: StoredPendingOperation,
  receipt: DeletionOperationReceipt,
): Promise<AccountDeletionStatus> {
  const finished = await finishPending(host, await host.loadPending(), context, op, receipt);
  if (!finished.resolved) return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
  if (finished.resolved.outcome === "settled") {
    return { dueAt: finished.resolved.dueAt, blockingOrgs: [], pending: null, resolved: finished.resolved };
  }
  try {
    const status = await fetchStatus(host);
    return { ...status, pending: null, resolved: finished.resolved };
  } catch (error) {
    if (error instanceof DeletionError && (error.code === "account-gone" || error.code === "locked")) throw error;
    return { dueAt: finished.resolved.dueAt, blockingOrgs: [], pending: null, resolved: finished.resolved };
  }
}

export async function accountDeletionStatus(host: DeletionHost): Promise<AccountDeletionStatus | null> {
  if (!host.core.linkedServer()) return null;
  const context = host.core.deletionContext();
  const step = await resolvePending(host, context, true);
  if (step.kind === "unknown" || step.kind === "open") {
    if (step.kind === "unknown") return { dueAt: null, blockingOrgs: [], pending: pendingView(step.op), resolved: null };
    try {
      const status = await fetchStatus(host);
      return { ...status, pending: pendingView(step.op), resolved: null };
    } catch (error) {
      if (error instanceof DeletionError && error.code === "account-gone") {
        await host.savePending(clearContext(await host.loadPending(), context));
      }
      throw error;
    }
  }
  if (step.kind === "resolved") {
    try {
      const status = await fetchStatus(host);
      return { ...status, pending: null, resolved: step.resolved };
    } catch (error) {
      if (error instanceof DeletionError && (error.code === "account-gone" || error.code === "locked")) throw error;
      return { dueAt: step.resolved.dueAt, blockingOrgs: [], pending: null, resolved: step.resolved };
    }
  }
  const status = await fetchStatus(host);
  return { ...status, pending: null, resolved: null };
}

export async function scheduleAccountDeletion(host: DeletionHost, password: string): Promise<AccountDeletionStatus> {
  if (!host.core.linkedServer()) throw new DeletionError("invalid", "not linked");
  if (!password) throw new DeletionError("invalid", "Enter your master password.");
  const secretKey = await host.secretKey();
  if (!secretKey) throw new DeletionError("needs-secret-key");
  try {
    host.core.checkPassword(password, secretKey);
  } catch {
    throw new DeletionError("wrong-password");
  }
  const context = host.core.deletionContext();
  const step = await resolvePending(host, context, false);
  if (step.kind === "unknown") return { dueAt: null, blockingOrgs: [], pending: pendingView(step.op), resolved: null };
  if (step.kind === "open" && (step.op.action !== "schedule" || step.op.legacyUnknown)) {
    return { dueAt: null, blockingOrgs: [], pending: pendingView(step.op), resolved: null };
  }
  if (step.kind === "resolved" && step.resolved.action === "schedule") {
    try {
      const status = await fetchStatus(host);
      return { ...status, pending: null, resolved: step.resolved };
    } catch (error) {
      if (error instanceof DeletionError && (error.code === "account-gone" || error.code === "locked")) throw error;
      return { dueAt: step.resolved.dueAt, blockingOrgs: [], pending: null, resolved: step.resolved };
    }
  }

  let op = step.kind === "open" ? step.op : null;
  if (!op) {
    const issued = await issueOperation(host, context, "schedule");
    if (!issued) {
      try {
        await login(host, password);
      } catch (error) {
        host.core.clearLogin();
        throw error;
      }
      const reply = await exchange(host, host.core.request("legacy-schedule"));
      host.core.clearLogin();
      if (!reply) return recordLegacyUnknown(host, context, "schedule");
      const outcome = host.core.classifyLegacySchedule(reply.status, reply.body);
      if (outcome.kind === "scheduled" && outcome.dueAt != null) {
        return {
          dueAt: outcome.dueAt,
          blockingOrgs: [],
          pending: null,
          resolved: { action: "schedule", outcome: "settled", dueAt: outcome.dueAt },
        };
      }
      if (outcome.kind === "blocked") {
        return {
          dueAt: null,
          blockingOrgs: outcome.blockingOrgs ?? [],
          pending: null,
          resolved: { action: "schedule", outcome: "blocked", dueAt: null },
        };
      }
      if (outcome.kind === "account-gone") throw new DeletionError("account-gone");
      return recordLegacyUnknown(host, context, "schedule");
    }
    if (issued.receipt) return finishSchedule(host, context, issued.op, issued.receipt);
    if (issued.op.expiresAt == null) return { dueAt: null, blockingOrgs: [], pending: pendingView(issued.op), resolved: null };
    op = issued.op;
  }

  try {
    await login(host, password);
  } catch (error) {
    host.core.clearLogin();
    if (!op.executeSent) {
      await host.savePending(removeId(await host.loadPending(), op.id));
      throw error;
    }
    return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
  }

  op.executeSent = true;
  await host.savePending(upsert(await host.loadPending(), op));
  const reply = await exchange(host, host.core.request("execute-schedule", idBytes(op.id)));
  host.core.clearLogin();
  if (!reply) return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
  const outcome = host.core.classifyExecute(reply.status, reply.body, idBytes(op.id), "schedule", op.expiresAt);
  if (outcome.kind === "account-gone") {
    await host.savePending(clearContext(await host.loadPending(), context));
    throw new DeletionError("account-gone");
  }
  if (outcome.kind !== "operation" || !outcome.operation) {
    return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
  }
  return finishSchedule(host, context, op, outcome.operation);
}

export async function cancelAccountDeletion(host: DeletionHost): Promise<AccountDeletionStatus> {
  if (!host.core.linkedServer()) throw new DeletionError("invalid", "not linked");
  const context = host.core.deletionContext();
  const step = await resolvePending(host, context, false);
  if (step.kind === "resolved" && step.resolved.action === "cancel" && step.resolved.outcome === "settled") {
    return { dueAt: null, blockingOrgs: [], pending: null, resolved: step.resolved };
  }
  if (step.kind === "open" && step.op.action === "cancel" && !step.op.legacyUnknown) {
    return executeCancel(host, context, step.op);
  }
  if ((step.kind === "unknown" || step.kind === "open") && step.op.action === "cancel") {
    return { dueAt: null, blockingOrgs: [], pending: pendingView(step.op), resolved: null };
  }

  const issued = await issueOperation(host, context, "cancel");
  if (!issued) {
    const reply = await exchange(host, host.core.request("legacy-cancel"));
    if (!reply) return recordLegacyUnknown(host, context, "cancel");
    const outcome = host.core.classifyLegacyCancel(reply.status, reply.body);
    if (outcome.kind === "cancelled") {
      await host.savePending(clearContext(await host.loadPending(), context));
      return { dueAt: null, blockingOrgs: [], pending: null, resolved: { action: "cancel", outcome: "settled", dueAt: null } };
    }
    if (outcome.kind === "already-deleted" || outcome.kind === "account-gone") {
      await host.savePending(clearContext(await host.loadPending(), context));
      throw new DeletionError("account-gone");
    }
    return recordLegacyUnknown(host, context, "cancel");
  }
  if (issued.receipt) {
    const finished = await finishPending(host, await host.loadPending(), context, issued.op, issued.receipt);
    return { dueAt: null, blockingOrgs: [], pending: finished.resolved ? null : pendingView(issued.op), resolved: finished.resolved };
  }
  if (issued.op.expiresAt == null) return { dueAt: null, blockingOrgs: [], pending: pendingView(issued.op), resolved: null };
  return executeCancel(host, context, issued.op);
}

async function executeCancel(host: DeletionHost, context: DeletionContext, op: StoredPendingOperation): Promise<AccountDeletionStatus> {
  op.executeSent = true;
  await host.savePending(upsert(await host.loadPending(), op));
  const reply = await exchange(host, host.core.request("execute-cancel", idBytes(op.id)));
  if (!reply) return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
  const outcome = host.core.classifyExecute(reply.status, reply.body, idBytes(op.id), "cancel", op.expiresAt);
  if (outcome.kind === "account-gone") {
    await host.savePending(clearContext(await host.loadPending(), context));
    throw new DeletionError("account-gone");
  }
  if (outcome.kind !== "operation" || !outcome.operation) {
    return { dueAt: null, blockingOrgs: [], pending: pendingView(op), resolved: null };
  }
  const finished = await finishPending(host, await host.loadPending(), context, op, outcome.operation);
  return { dueAt: null, blockingOrgs: [], pending: finished.resolved ? null : pendingView(op), resolved: finished.resolved };
}
