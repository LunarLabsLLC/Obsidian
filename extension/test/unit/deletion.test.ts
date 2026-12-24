import { expect, test } from "bun:test";
import {
  accountDeletionStatus,
  cancelAccountDeletion,
  type DeletionCore,
  type DeletionHost,
  type DeletionReply,
  type DeletionRequest,
  hexId,
  type StoredPendingOperation,
  scheduleAccountDeletion,
} from "../../src/shared/deletion.ts";

const ID = new Uint8Array(16).fill(7);
const CONTEXT = { server: "https://vault.example", account: "aa".repeat(16), device: "bb".repeat(16) };

function receipt(
  state: "open" | "settled" | "refused",
  action: "schedule" | "cancel",
  extra: Partial<{ dueAt: number | null; refusal: string | null }> = {},
) {
  return {
    id: hexId(ID),
    state,
    action,
    dueAt: extra.dueAt ?? (state === "settled" && action === "schedule" ? 1_800_000_000 : null),
    refusal: extra.refusal ?? null,
    expiresAt: 1_700_000_600,
  };
}

function host(script: {
  issue?: { kind: string; operation?: ReturnType<typeof receipt> };
  execute?: { kind: string; operation?: ReturnType<typeof receipt> };
  lookup?: { kind: string; operation?: ReturnType<typeof receipt> };
  status?: { dueAt: number | null; blockingOrgs: string[] };
  pending?: StoredPendingOperation[];
}): DeletionHost & { pending: StoredPendingOperation[]; sent: string[] } {
  const pending = [...(script.pending ?? [])];
  const sent: string[] = [];
  const core: DeletionCore = {
    linkedServer: () => CONTEXT.server,
    deletionContext: () => CONTEXT,
    randomId: () => ID,
    request: (kind) => {
      sent.push(kind);
      return { method: "POST", url: `${CONTEXT.server}/v1/${kind}`, headers: {}, body: [1] };
    },
    checkPassword: () => undefined,
    loginStart: () => new Uint8Array([1]),
    loginContinue: () => new Uint8Array([2]),
    loginFinish: () => undefined,
    clearLogin: () => undefined,
    classifyIssue: () => script.issue ?? { kind: "operation", operation: receipt("open", "schedule") },
    classifyLookup: () => script.lookup ?? { kind: "unknown" },
    classifyExecute: () => script.execute ?? { kind: "operation", operation: receipt("settled", "schedule") },
    classifyLegacySchedule: () => ({ kind: "unknown" }),
    classifyLegacyCancel: () => ({ kind: "unknown" }),
    decodeStatus: () => script.status ?? { dueAt: null, blockingOrgs: [] },
  };
  return {
    pending,
    sent,
    core,
    secretKey: async () => "A3-SECRET",
    loadPending: async () => pending.map((entry) => ({ ...entry })),
    savePending: async (operations) => {
      pending.splice(0, pending.length, ...operations);
    },
    exchange: async (request: DeletionRequest): Promise<DeletionReply | null> => {
      if (request.url.endsWith("/status")) return { status: 200, body: new Uint8Array([1]) };
      return { status: 200, body: new Uint8Array([1]) };
    },
    loginExchange: async () => ({ status: 200, body: new Uint8Array([1]) }),
    live: () => true,
  };
}

test("status keeps an issued operation unknown when lookup cannot confirm it", async () => {
  const current = host({
    pending: [
      {
        id: hexId(ID),
        account: CONTEXT.account,
        device: CONTEXT.device,
        server: CONTEXT.server,
        action: "schedule",
        expiresAt: 1_700_000_600,
        executeSent: true,
        legacyUnknown: false,
      },
    ],
    lookup: { kind: "unknown" },
    status: { dueAt: null, blockingOrgs: [] },
  });
  const view = await accountDeletionStatus(current);
  expect(view?.pending?.id).toBe(hexId(ID));
  expect(view?.dueAt).toBeNull();
  expect(current.pending).toHaveLength(1);
});

test("an unchanged account status does not settle a pending schedule", async () => {
  const current = host({
    pending: [
      {
        id: hexId(ID),
        account: CONTEXT.account,
        device: CONTEXT.device,
        server: CONTEXT.server,
        action: "schedule",
        expiresAt: 1_700_000_600,
        executeSent: true,
        legacyUnknown: false,
      },
    ],
    lookup: { kind: "operation", operation: receipt("open", "schedule") },
    status: { dueAt: null, blockingOrgs: [] },
  });
  const view = await accountDeletionStatus(current);
  expect(view?.pending?.action).toBe("schedule");
  expect(view?.dueAt).toBeNull();
});

test("schedule stores the operation id before execute and settles from the receipt", async () => {
  const current = host({
    issue: { kind: "operation", operation: receipt("open", "schedule") },
    execute: { kind: "operation", operation: receipt("settled", "schedule", { dueAt: 1_800_000_000 }) },
  });
  const view = await scheduleAccountDeletion(current, "master password");
  expect(current.sent[0]).toBe("issue");
  expect(current.sent).toContain("execute-schedule");
  expect(view.dueAt).toBe(1_800_000_000);
  expect(view.pending).toBeNull();
  expect(current.pending).toHaveLength(0);
});

test("a lost execute reply stays unknown and keeps the stored operation", async () => {
  const current = host({
    issue: { kind: "operation", operation: receipt("open", "schedule") },
  });
  current.exchange = async (request) => {
    if (request.url.endsWith("/execute-schedule")) return null;
    return { status: 200, body: new Uint8Array([1]) };
  };
  const view = await scheduleAccountDeletion(current, "master password");
  expect(view.pending?.action).toBe("schedule");
  expect(current.pending[0]?.executeSent).toBe(true);
});

test("cancel settles from the matching receipt", async () => {
  const current = host({
    issue: { kind: "operation", operation: receipt("open", "cancel") },
    execute: { kind: "operation", operation: receipt("settled", "cancel") },
  });
  const view = await cancelAccountDeletion(current);
  expect(view.dueAt).toBeNull();
  expect(view.resolved?.outcome).toBe("settled");
  expect(current.pending).toHaveLength(0);
});
