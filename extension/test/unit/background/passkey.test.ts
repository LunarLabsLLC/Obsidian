import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import type {
  PasskeyAssertInput,
  PasskeyAssertion,
  PasskeyRegisterInput,
  PasskeyRegistration,
  StoredPasskey,
} from "../../../src/background/vault.ts";
import { useVaultMock } from "./vault-mock.ts";

const passkey = await import("../../../src/background/passkey.ts");

const from = (origin: string, path = "/sign-in") => ({ origin, url: `${origin}${path}` });

function senderFor(origin: string, overrides: Partial<chrome.runtime.MessageSender> = {}): chrome.runtime.MessageSender {
  return {
    origin,
    url: `${origin}/sign-in`,
    tab: { id: 1 } as chrome.tabs.Tab,
    frameId: 0,
    documentId: "doc-1",
    ...overrides,
  };
}

let unlocked = true;
let epoch = 1;
let storedPasskeys: StoredPasskey[] = [];
let registerCalls: { vaultId: string; request: PasskeyRegisterInput }[] = [];
let assertCalls: { vaultId: string; id: string; request: PasskeyAssertInput }[] = [];
let passkeysForCalls: { rpId: string; allow?: readonly string[] }[] = [];
let vaultsCalls = 0;
let personalVaultCalls = 0;
let pendingWrites: (() => void)[] = [];
let holdWrites = false;
let nextWasmError: Error | null = null;
let credentialCounter = 0;

function registerPayload(overrides: Record<string, unknown> = {}) {
  return {
    challenge: "Y3JlYXRlLWNoYWxsZW5nZQ",
    userHandle: "dXNlci1oYW5kbGU",
    username: "ada@example.com",
    algorithms: [-7],
    ...overrides,
  };
}

function assertPayload(overrides: Record<string, unknown> = {}) {
  return {
    challenge: "YXNzZXJ0LWNoYWxsZW5nZQ",
    ...overrides,
  };
}

async function flushPendingWrites(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 0));
  while (pendingWrites.length) pendingWrites.shift()?.();
  await new Promise((resolve) => setTimeout(resolve, 0));
}

beforeEach(() => {
  unlocked = true;
  epoch = 1;
  storedPasskeys = [];
  registerCalls = [];
  assertCalls = [];
  passkeysForCalls = [];
  vaultsCalls = 0;
  personalVaultCalls = 0;
  pendingWrites = [];
  holdWrites = false;
  nextWasmError = null;
  credentialCounter = 0;

  useVaultMock({
    isUnlocked: () => unlocked,
    lockEpoch: () => (unlocked ? epoch : 0),
    vaults: () => {
      vaultsCalls++;
      if (!unlocked) throw new Error("locked");
      return [
        { id: "vault-personal", name: "Personal" },
        { id: "vault-work", name: "Work" },
      ];
    },
    personalVault: () => {
      personalVaultCalls++;
      if (!unlocked) throw new Error("locked");
      return "vault-personal";
    },
    passkeysFor: (rpId: string, allow?: readonly string[]) => {
      passkeysForCalls.push({ rpId, allow });
      if (!unlocked) throw new Error("locked");
      const allowed = allow?.length ? new Set(allow) : null;
      return storedPasskeys
        .filter((entry) => entry.rpId === rpId && (!allowed || allowed.has(entry.credentialId)))
        .map((entry) => ({ ...entry }));
    },
    registerPasskey: async (vaultId: string, request: PasskeyRegisterInput): Promise<PasskeyRegistration> => {
      registerCalls.push({ vaultId, request });
      if (holdWrites) await new Promise<void>((resolve) => pendingWrites.push(resolve));
      if (nextWasmError) {
        const error = nextWasmError;
        nextWasmError = null;
        throw error;
      }
      credentialCounter++;
      const itemId = `item-${credentialCounter}`;
      const credentialId = Buffer.from(`cred-${credentialCounter}`).toString("base64url");
      storedPasskeys.push({
        vault: vaultId,
        id: itemId,
        rpId: request.rpId,
        credentialId,
        username: request.username,
      });
      return {
        itemId,
        credentialId,
        clientDataJSON: JSON.stringify({
          type: "webauthn.create",
          challenge: request.challenge,
          origin: request.origin,
          crossOrigin: false,
        }),
        attestationObject: "YXR0ZXN0YXRpb24",
        authenticatorData: "YXV0aGRhdGE",
        publicKeyDer: "cHVia2V5",
      };
    },
    trash: async (_vaultId: string, id: string) => {
      storedPasskeys = storedPasskeys.filter((entry) => entry.id !== id);
    },
    assertPasskey: async (vaultId: string, id: string, request: PasskeyAssertInput): Promise<PasskeyAssertion> => {
      assertCalls.push({ vaultId, id, request });
      if (holdWrites) await new Promise<void>((resolve) => pendingWrites.push(resolve));
      if (nextWasmError) {
        const error = nextWasmError;
        nextWasmError = null;
        throw error;
      }
      return {
        credentialId: request.credentialId,
        clientDataJSON: JSON.stringify({
          type: "webauthn.get",
          challenge: request.challenge,
          origin: request.origin,
          crossOrigin: false,
        }),
        authenticatorData: "YXV0aGRhdGE",
        signature: "c2lnbmF0dXJl",
        userHandle: "dXNlci1oYW5kbGU",
      };
    },
  });
});

afterEach(() => {
  passkey.cancelOnLock();
});

describe("passkey origin", () => {
  test("the origin comes from the sender and defaults the rp id to its host", () => {
    expect(passkey.passkeyOrigin(from("https://login.example.co.uk"))).toEqual({
      origin: "https://login.example.co.uk",
      rpId: "login.example.co.uk",
      registrableDomain: "example.co.uk",
    });
  });

  test("a parent up to the registrable domain is accepted", () => {
    expect(passkey.passkeyOrigin(from("https://a.login.example.co.uk"), "example.co.uk")?.rpId).toBe("example.co.uk");
    expect(passkey.passkeyOrigin(from("https://alice.github.io"), "alice.github.io")?.rpId).toBe("alice.github.io");
  });

  test("a public suffix is refused as rp id", () => {
    expect(passkey.passkeyOrigin(from("https://login.example.co.uk"), "co.uk")).toBeNull();
    expect(passkey.passkeyOrigin(from("https://login.example.co.uk"), "uk")).toBeNull();
    expect(passkey.passkeyOrigin(from("https://alice.github.io"), "github.io")).toBeNull();
  });

  test("an unrelated or child domain is refused", () => {
    expect(passkey.passkeyOrigin(from("https://example.com"), "example.org")).toBeNull();
    expect(passkey.passkeyOrigin(from("https://example.com"), "evilexample.com")).toBeNull();
    expect(passkey.passkeyOrigin(from("https://evilexample.com"), "example.com")).toBeNull();
    expect(passkey.passkeyOrigin(from("https://example.com"), "login.example.com")).toBeNull();
  });

  test("ip origins are refused", () => {
    expect(passkey.passkeyOrigin(from("https://127.0.0.1"))).toBeNull();
    expect(passkey.passkeyOrigin(from("https://[::1]"))).toBeNull();
  });

  test("http is refused except on localhost", () => {
    expect(passkey.passkeyOrigin(from("http://example.com"))).toBeNull();
    expect(passkey.passkeyOrigin(from("http://localhost:8080"))?.rpId).toBe("localhost");
    expect(passkey.passkeyOrigin(from("http://app.localhost"))?.rpId).toBe("app.localhost");
    expect(passkey.passkeyOrigin(from("http://localhost.example.com"))).toBeNull();
  });

  test("a sender without a matching origin is refused", () => {
    expect(passkey.passkeyOrigin({ url: "https://example.com/" })).toBeNull();
    expect(passkey.passkeyOrigin({ origin: "null", url: "https://example.com/" })).toBeNull();
    expect(passkey.passkeyOrigin({ origin: "https://example.com", url: "https://other.com/" })).toBeNull();
    expect(passkey.passkeyOrigin({ origin: "https://example.com" })).toBeNull();
    expect(passkey.passkeyOrigin({ origin: "chrome-extension://abc", url: "chrome-extension://abc/x" })).toBeNull();
  });
});

describe("passkey ceremony orchestration", () => {
  test("valid registration and assertion round-trip uses sender origin and ignores payload origin", async () => {
    const sender = senderFor("https://login.example.com", { tab: { id: 10 } as chrome.tabs.Tab, frameId: 0, documentId: "doc-a" });
    const regStart = passkey.startRegistration(
      sender,
      registerPayload({
        origin: "https://spoofed.example.org",
        rpId: "login.example.com",
      }),
    );
    expect(regStart.ok).toBe(true);
    if (!regStart.ok) return;

    const regView = passkey.getPending(regStart.id);
    expect(regView).toEqual({
      id: regStart.id,
      kind: "register",
      rpId: "login.example.com",
      origin: "https://login.example.com",
      tabId: 10,
      frameId: 0,
      username: "ada@example.com",
      vaults: [
        { id: "vault-personal", name: "Personal" },
        { id: "vault-work", name: "Work" },
      ],
      defaultVault: "vault-personal",
    });
    expect("challenge" in (regView ?? {})).toBe(false);
    expect("userHandle" in (regView ?? {})).toBe(false);

    const regApproval = await passkey.approve(regStart.id, { vaultId: "vault-work" });
    expect(regApproval).toEqual({ ok: true });
    const regResult = await regStart.result;
    expect(regResult.ok).toBe(true);
    if (!regResult.ok) return;

    expect(registerCalls).toHaveLength(1);
    expect(registerCalls[0]).toEqual({
      vaultId: "vault-work",
      request: {
        rpId: "login.example.com",
        origin: "https://login.example.com",
        registrableDomain: "example.com",
        challenge: "Y3JlYXRlLWNoYWxsZW5nZQ",
        userHandle: "dXNlci1oYW5kbGU",
        username: "ada@example.com",
        algorithms: [-7],
        exclude: [],
        verificationRequired: false,
      },
    });
    expect(passkey.getPending(regStart.id)).toBeNull();

    const assertStart = passkey.startAssertion(
      sender,
      assertPayload({
        origin: "https://spoofed.example.org",
        allowCredentials: [regResult.value.credentialId],
      }),
    );
    expect(assertStart.ok).toBe(true);
    if (!assertStart.ok) return;

    const assertView = passkey.getPending(assertStart.id);
    expect(assertView).toEqual({
      id: assertStart.id,
      kind: "assert",
      rpId: "login.example.com",
      origin: "https://login.example.com",
      tabId: 10,
      frameId: 0,
      credentials: [{ vault: "vault-work", id: regResult.value.itemId, username: "ada@example.com" }],
    });

    const assertApproval = await passkey.approve(assertStart.id);
    expect(assertApproval).toEqual({ ok: true });
    const assertResult = await assertStart.result;
    expect(assertResult.ok).toBe(true);
    if (!assertResult.ok) return;
    expect(assertResult.value.credentialId).toBe(regResult.value.credentialId);
    expect(assertCalls).toEqual([
      {
        vaultId: "vault-work",
        id: regResult.value.itemId,
        request: {
          rpId: "login.example.com",
          origin: "https://login.example.com",
          registrableDomain: "example.com",
          challenge: "YXNzZXJ0LWNoYWxsZW5nZQ",
          credentialId: regResult.value.credentialId,
          verificationRequired: false,
        },
      },
    ]);
  });

  test("refuses invalid, ip, public-suffix, and mismatched rp id requests without touching the vault", () => {
    const cases: [chrome.runtime.MessageSender, Record<string, unknown>][] = [
      [senderFor("https://127.0.0.1"), registerPayload()],
      [senderFor("https://[::1]"), registerPayload()],
      [senderFor("https://login.example.co.uk"), registerPayload({ rpId: "co.uk" })],
      [senderFor("https://alice.github.io"), registerPayload({ rpId: "github.io" })],
      [senderFor("https://example.com"), registerPayload({ rpId: "other.com" })],
      [senderFor("https://example.com"), registerPayload({ rpId: "sub.example.com" })],
      [senderFor("http://example.com"), registerPayload()],
      [senderFor("https://example.com", { origin: "null" }), registerPayload()],
      [senderFor("https://example.com", { url: "https://other.com/sign-in" }), registerPayload()],
      [senderFor("https://example.com", { tab: undefined }), registerPayload()],
      [senderFor("https://example.com", { frameId: undefined }), registerPayload()],
    ];

    for (const [sender, payload] of cases) {
      expect(passkey.startRegistration(sender, payload)).toEqual({ ok: false, error: "origin-not-allowed" });
      expect(passkey.startAssertion(sender, assertPayload({ rpId: payload.rpId }))).toEqual({
        ok: false,
        error: "origin-not-allowed",
      });
    }

    expect(passkey.startRegistration(senderFor("https://example.com"), registerPayload({ challenge: "bad+base64" }))).toEqual({
      ok: false,
      error: "invalid-request",
    });
    expect(passkey.startRegistration(senderFor("https://example.com"), registerPayload({ algorithms: ["ES256"] }))).toEqual({
      ok: false,
      error: "invalid-request",
    });
    expect(registerCalls).toHaveLength(0);
    expect(assertCalls).toHaveLength(0);
    expect(passkeysForCalls).toHaveLength(0);
  });

  test("refuses senders from another extension id when chrome.runtime.id is set", () => {
    const previous = (globalThis as { chrome?: unknown }).chrome;
    Object.assign(globalThis, { chrome: { runtime: { id: "expected-ext-id" } } });
    try {
      const foreign = senderFor("https://example.com", { id: "other-ext-id" });
      expect(passkey.startRegistration(foreign, registerPayload())).toEqual({ ok: false, error: "origin-not-allowed" });
      const owned = senderFor("https://example.com", { id: "expected-ext-id" });
      const started = passkey.startRegistration(owned, registerPayload());
      expect(started.ok).toBe(true);
    } finally {
      Object.assign(globalThis, { chrome: previous });
    }
  });

  test("refuses ceremonies when the vault is locked without leaking stored credential metadata", () => {
    storedPasskeys.push({
      vault: "vault-personal",
      id: "item-secret",
      rpId: "example.com",
      credentialId: "Y3JlZC0x",
      username: "hidden@example.com",
    });
    unlocked = false;

    const sender = senderFor("https://example.com");
    expect(passkey.startRegistration(sender, registerPayload())).toEqual({ ok: false, error: "locked" });
    expect(passkey.startAssertion(sender, assertPayload())).toEqual({ ok: false, error: "locked" });
    expect(passkey.listPending()).toEqual([]);
    expect(passkeysForCalls).toHaveLength(0);
    expect(registerCalls).toHaveLength(0);
    expect(assertCalls).toHaveLength(0);
    expect(vaultsCalls).toBe(0);
    expect(personalVaultCalls).toBe(0);
  });

  test("tab close and navigation cancel pending approvals and block stale approval delivery", async () => {
    const sender = senderFor("https://example.com", { tab: { id: 21 } as chrome.tabs.Tab, frameId: 0, documentId: "doc-21" });
    const first = passkey.startRegistration(sender, registerPayload());
    expect(first.ok).toBe(true);
    if (!first.ok) return;

    passkey.cancelTab(21, "navigation");
    expect(await first.result).toEqual({ ok: false, error: "cancelled", reason: "navigation" });
    expect(await passkey.approve(first.id)).toEqual({ ok: false, error: "cancelled" });
    expect(registerCalls).toHaveLength(0);

    const second = passkey.startRegistration(sender, registerPayload());
    expect(second.ok).toBe(true);
    if (!second.ok) return;

    passkey.cancelTab(21, "tab-closed");
    expect(await second.result).toEqual({ ok: false, error: "cancelled", reason: "tab-closed" });
    expect(await passkey.approve(second.id)).toEqual({ ok: false, error: "cancelled" });
    expect(registerCalls).toHaveLength(0);
  });

  test("document replacement cancels pending approval in the replaced frame and top-frame replacement cancels subframes", async () => {
    const topSender = senderFor("https://app.example.com", { tab: { id: 31 } as chrome.tabs.Tab, frameId: 0, documentId: "top-1" });
    const subSender = senderFor("https://auth.example.com", { tab: { id: 31 } as chrome.tabs.Tab, frameId: 4, documentId: "sub-1" });
    const siblingSender = senderFor("https://other.example.com", {
      tab: { id: 31 } as chrome.tabs.Tab,
      frameId: 5,
      documentId: "sub-2",
    });
    const otherTabSender = senderFor("https://keep.example.com", { tab: { id: 32 } as chrome.tabs.Tab, frameId: 0, documentId: "keep-1" });

    passkey.documentArrived(31, 0, "top-1", "https://app.example.com");
    const sub = passkey.startRegistration(subSender, registerPayload());
    const sibling = passkey.startRegistration(siblingSender, registerPayload());
    const otherTab = passkey.startRegistration(otherTabSender, registerPayload());
    expect(sub.ok && sibling.ok && otherTab.ok).toBe(true);
    if (!sub.ok || !sibling.ok || !otherTab.ok) return;

    passkey.documentArrived(31, 4, "sub-1", "https://auth.example.com");
    expect(passkey.getPending(sub.id)).not.toBeNull();

    passkey.documentArrived(31, 4, "sub-replaced", "https://auth.example.com");
    expect(await sub.result).toEqual({ ok: false, error: "cancelled", reason: "document-replaced" });
    expect(passkey.getPending(sibling.id)).not.toBeNull();
    expect(passkey.getPending(otherTab.id)).not.toBeNull();

    passkey.documentArrived(31, 0, "top-2", "https://app.example.com");
    expect(await sibling.result).toEqual({ ok: false, error: "cancelled", reason: "document-replaced" });
    expect(passkey.getPending(otherTab.id)).not.toBeNull();

    const firefoxSender = senderFor("https://app.example.com", {
      tab: { id: 33 } as chrome.tabs.Tab,
      frameId: 0,
      documentId: undefined,
    });
    const firefoxCeremony = passkey.startRegistration(firefoxSender, registerPayload());
    expect(firefoxCeremony.ok).toBe(true);
    if (!firefoxCeremony.ok) return;
    passkey.documentArrived(33, 0, null, "https://app.example.com");
    expect(await firefoxCeremony.result).toEqual({ ok: false, error: "cancelled", reason: "document-replaced" });

    const top = passkey.startRegistration(topSender, registerPayload());
    expect(top.ok).toBe(true);
    if (!top.ok) return;
    expect(
      await passkey.approve(top.id, undefined, {
        tabId: 31,
        frameId: 0,
        documentId: "different-doc",
        origin: "https://app.example.com",
      }),
    ).toEqual({ ok: false, error: "cancelled" });
    expect(await top.result).toEqual({ ok: false, error: "cancelled", reason: "document-replaced" });

    expect(await passkey.approve(otherTab.id)).toEqual({ ok: true });
    expect((await otherTab.result).ok).toBe(true);
  });

  test("vault lock and vault session epoch changes cancel pending approvals without executing wasm", async () => {
    const sender = senderFor("https://example.com", { tab: { id: 41 } as chrome.tabs.Tab, documentId: "doc-41" });
    const first = passkey.startRegistration(sender, registerPayload());
    expect(first.ok).toBe(true);
    if (!first.ok) return;

    unlocked = false;
    passkey.cancelOnLock();
    expect(await first.result).toEqual({ ok: false, error: "cancelled", reason: "vault-locked" });
    expect(passkey.listPending()).toEqual([]);
    expect(await passkey.approve(first.id)).toEqual({ ok: false, error: "cancelled" });
    expect(registerCalls).toHaveLength(0);

    unlocked = true;
    epoch = 2;
    const second = passkey.startRegistration(sender, registerPayload());
    expect(second.ok).toBe(true);
    if (!second.ok) return;

    epoch = 3;
    expect(passkey.getPending(second.id)).toBeNull();
    expect(await passkey.approve(second.id)).toEqual({ ok: false, error: "locked" });
    expect(await second.result).toEqual({ ok: false, error: "cancelled", reason: "vault-locked" });
    expect(registerCalls).toHaveLength(0);
  });

  test("in-flight cancellation during vault persistence prevents delivering a stale result", async () => {
    holdWrites = true;
    const sender = senderFor("https://example.com", { tab: { id: 51 } as chrome.tabs.Tab, documentId: "doc-51" });
    const started = passkey.startRegistration(sender, registerPayload());
    expect(started.ok).toBe(true);
    if (!started.ok) return;

    const approval = passkey.approve(started.id);
    const duplicate = passkey.approve(started.id);
    expect(await duplicate).toEqual({ ok: false, error: "cancelled" });

    passkey.cancelTab(51, "navigation");
    await flushPendingWrites();

    expect(await approval).toEqual({ ok: false, error: "cancelled" });
    expect(await started.result).toEqual({ ok: false, error: "cancelled", reason: "navigation" });
    expect(registerCalls).toHaveLength(1);
    expect(storedPasskeys).toEqual([]);
  });

  test("multiple assertion credentials require explicit selection and reject mismatched choices", async () => {
    storedPasskeys.push(
      { vault: "vault-personal", id: "item-1", rpId: "example.com", credentialId: "Y3JlZC0x", username: "one@example.com" },
      { vault: "vault-work", id: "item-2", rpId: "example.com", credentialId: "Y3JlZC0y", username: "two@example.com" },
      { vault: "vault-personal", id: "item-other", rpId: "other.com", credentialId: "Y3JlZC0z", username: "other@other.com" },
    );
    const sender = senderFor("https://example.com", { tab: { id: 61 } as chrome.tabs.Tab, documentId: "doc-61" });
    const started = passkey.startAssertion(sender, assertPayload());
    expect(started.ok).toBe(true);
    if (!started.ok) return;

    expect(await passkey.approve(started.id)).toEqual({ ok: false, error: "invalid-request" });
    expect(await passkey.approve(started.id, { vaultId: "vault-personal", itemId: "item-other" })).toEqual({
      ok: false,
      error: "not-allowed",
    });
    expect(assertCalls).toHaveLength(0);

    expect(await passkey.approve(started.id, { vaultId: "vault-work", itemId: "item-2" })).toEqual({ ok: true });
    const result = await started.result;
    expect(result.ok).toBe(true);
    if (result.ok) expect(result.value.credentialId).toBe("Y3JlZC0y");
  });

  test("denial, superseding ceremonies, missing credentials, and wasm errors are handled cleanly", async () => {
    const sender = senderFor("https://example.com", { tab: { id: 71 } as chrome.tabs.Tab, documentId: "doc-71" });
    expect(passkey.startAssertion(sender, assertPayload())).toEqual({ ok: false, error: "no-credentials" });

    const first = passkey.startRegistration(sender, registerPayload());
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    const second = passkey.startRegistration(sender, registerPayload());
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(await first.result).toEqual({ ok: false, error: "cancelled", reason: "superseded" });

    expect(passkey.deny(second.id)).toBe(true);
    expect(passkey.deny(second.id)).toBe(false);
    expect(await second.result).toEqual({ ok: false, error: "denied" });

    const third = passkey.startRegistration(sender, registerPayload({ verificationRequired: true }));
    expect(third.ok).toBe(true);
    if (!third.ok) return;
    nextWasmError = new Error("the site requires user verification, which was not done");
    expect(await passkey.approve(third.id)).toEqual({ ok: false, error: "verification-required" });
    expect(await third.result).toEqual({ ok: false, error: "verification-required" });
  });
});
