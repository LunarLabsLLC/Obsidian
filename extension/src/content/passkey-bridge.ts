import type { PageRequest } from "../shared/messages.ts";
import { isRecord, parseAssertRequest, parseRegisterRequest, randomId } from "../shared/passkey.ts";
import {
  assertionCredential,
  type PageAssertion,
  type PageCredential,
  type PageRegistration,
  pageAssertion,
  pageRegistration,
  registrationCredential,
} from "./passkey-credential.ts";
import {
  classifyCreateOptions,
  classifyGetOptions,
  isRpId,
  type PasskeyAssertWire,
  type PasskeyFrame,
  type PasskeyOperation,
  type PasskeyOptionsClassification,
  type PasskeyRegisterWire,
  passkeyPolicyDenial,
} from "./passkey-policy.ts";

export const PASSKEY_CHANNEL = "obsidian-passkey";
export const PASSKEY_HELLO = "obsidian-passkey-hello";
export const PASSKEY_TOKEN = "obsidian-passkey-token";
export const MAX_PASSKEY_TIMEOUT_MS = 5 * 60 * 1000;

const ID = /^[0-9a-f]{32}$/;
const REQUEST_KEYS = new Set(["channel", "token", "type", "id", "operation", "request", "timeoutMs"]);
const CANCEL_KEYS = new Set(["channel", "token", "type", "id"]);
const REGISTER_KEYS = new Set(["rpId", "challenge", "userHandle", "username", "algorithms", "exclude", "verificationRequired"]);
const ASSERT_KEYS = new Set(["rpId", "challenge", "allowCredentials", "verificationRequired"]);

export type PasskeyBridgeErrorName = "NotAllowedError" | "AbortError" | "InvalidStateError";

export type PasskeyBridgeOutcome =
  | { kind: "credential"; operation: "create"; value: PageRegistration }
  | { kind: "credential"; operation: "get"; value: PageAssertion }
  | { kind: "native" }
  | { kind: "error"; name: PasskeyBridgeErrorName };

type BridgeRequest =
  | { type: "request"; id: string; operation: "create"; request: PasskeyRegisterWire; timeoutMs: number }
  | { type: "request"; id: string; operation: "get"; request: PasskeyAssertWire; timeoutMs: number };

type BridgeMessage = BridgeRequest | { type: "cancel"; id: string };

export interface BridgeWindow extends PasskeyFrame {
  addEventListener(type: string, listener: (event: Event) => void): void;
  removeEventListener(type: string, listener: (event: Event) => void): void;
  postMessage(message: unknown, targetOrigin: string): void;
}

export interface NativeCredentials {
  create(options?: CredentialCreationOptions): Promise<Credential | null>;
  get(options?: CredentialRequestOptions): Promise<Credential | null>;
}

const NATIVE: PasskeyBridgeOutcome = { kind: "native" };
const failure = (name: PasskeyBridgeErrorName) => ({ kind: "error", name }) as const;

function targetOrigin(win: BridgeWindow): string {
  return win.origin && win.origin !== "null" ? win.origin : "*";
}

function onlyKeys(record: Record<string, unknown>, allowed: Set<string>): boolean {
  return Object.keys(record).every((key) => allowed.has(key));
}

function bridgeMessage(data: unknown, token: string): BridgeMessage | null {
  if (!isRecord(data) || data.channel !== PASSKEY_CHANNEL || data.token !== token) return null;
  if (typeof data.id !== "string" || !ID.test(data.id)) return null;
  if (data.type === "cancel") return onlyKeys(data, CANCEL_KEYS) ? { type: "cancel", id: data.id } : null;
  if (data.type !== "request" || !onlyKeys(data, REQUEST_KEYS)) return null;
  const { request, timeoutMs } = data;
  if (typeof timeoutMs !== "number" || !Number.isFinite(timeoutMs) || timeoutMs <= 0) return null;
  if (!isRecord(request) || !isRpId(request.rpId)) return null;
  const rpId = request.rpId === undefined ? {} : { rpId: request.rpId };
  const timeout = Math.min(timeoutMs, MAX_PASSKEY_TIMEOUT_MS);
  if (data.operation === "create") {
    const parsed = onlyKeys(request, REGISTER_KEYS) ? parseRegisterRequest(request) : null;
    return parsed && { type: "request", id: data.id, operation: "create", request: { ...parsed, ...rpId }, timeoutMs: timeout };
  }
  if (data.operation === "get") {
    const parsed = onlyKeys(request, ASSERT_KEYS) ? parseAssertRequest(request) : null;
    return parsed && { type: "request", id: data.id, operation: "get", request: { ...parsed, ...rpId }, timeoutMs: timeout };
  }
  return null;
}

function credentialOutcome(operation: PasskeyOperation, value: unknown): Exclude<PasskeyBridgeOutcome, { kind: "native" }> {
  if (operation === "create") {
    const registration = pageRegistration(value);
    return registration ? { kind: "credential", operation, value: registration } : failure("NotAllowedError");
  }
  const assertion = pageAssertion(value);
  return assertion ? { kind: "credential", operation, value: assertion } : failure("NotAllowedError");
}

function outcomeOf(operation: PasskeyOperation, result: unknown): PasskeyBridgeOutcome {
  if (!isRecord(result)) return NATIVE;
  if (result.ok === true) return credentialOutcome(operation, result.value);
  switch (result.error) {
    case "excluded":
      return failure("InvalidStateError");
    case "cancelled":
    case "not-allowed":
    case "verification-required":
    case "failed":
      return failure("NotAllowedError");
    default:
      return NATIVE;
  }
}

function sendToBackground(message: PageRequest): Promise<unknown> {
  return chrome.runtime.sendMessage(message);
}

export function startPasskeyBridge(
  win: BridgeWindow,
  send: (message: PageRequest) => Promise<unknown> = sendToBackground,
): { token: string; stop: () => void } {
  const token = randomId();
  const target = targetOrigin(win);
  const inFlight = new Map<string, (outcome: PasskeyBridgeOutcome, cancelBackground: boolean) => void>();

  const reply = (id: string, outcome: PasskeyBridgeOutcome) =>
    win.postMessage({ channel: PASSKEY_CHANNEL, token, type: "response", id, outcome }, target);

  const cancelAll = () => {
    for (const finish of [...inFlight.values()]) finish(failure("AbortError"), true);
  };

  const run = (message: BridgeRequest) => {
    let done = false;
    const finish = (outcome: PasskeyBridgeOutcome, cancelBackground: boolean) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      inFlight.delete(message.id);
      if (cancelBackground) send({ kind: "page:passkey-cancel" }).catch(() => undefined);
      reply(message.id, outcome);
    };
    const timer = setTimeout(() => finish(failure("NotAllowedError"), true), message.timeoutMs);
    inFlight.set(message.id, finish);
    send({ kind: "page:passkey", operation: message.operation, request: message.request }).then(
      (result) => finish(outcomeOf(message.operation, result), false),
      () => finish(NATIVE, false),
    );
  };

  const onMessage = (event: Event) => {
    const { source, data } = event as MessageEvent;
    if (source !== win) return;
    const message = bridgeMessage(data, token);
    if (!message) return;
    if (message.type === "cancel") return inFlight.get(message.id)?.(failure("AbortError"), true);
    if (inFlight.has(message.id)) return;
    for (const finish of [...inFlight.values()]) finish(failure("AbortError"), true);
    if (passkeyPolicyDenial(message.operation, win)) return reply(message.id, NATIVE);
    run(message);
  };

  win.addEventListener("message", onMessage);
  win.addEventListener("pagehide", cancelAll);
  return {
    token,
    stop: () => {
      win.removeEventListener("message", onMessage);
      win.removeEventListener("pagehide", cancelAll);
      cancelAll();
    },
  };
}

export function passkeyClient(token: string, win: BridgeWindow, native: NativeCredentials) {
  const target = targetOrigin(win);

  async function call<T>(
    operation: PasskeyOperation,
    options: CredentialCreationOptions | CredentialRequestOptions | undefined,
    classification: PasskeyOptionsClassification<T>,
  ): Promise<unknown> {
    const fallback = () =>
      operation === "create" ? native.create(options as CredentialCreationOptions) : native.get(options as CredentialRequestOptions);
    if (classification.kind === "passthrough") return fallback();
    if (classification.kind === "invalid") throw new TypeError(classification.message);
    const signal = options?.signal;
    signal?.throwIfAborted();
    const id = randomId();
    const timeoutMs = Math.min(classification.timeoutMs ?? MAX_PASSKEY_TIMEOUT_MS, MAX_PASSKEY_TIMEOUT_MS);
    const outcome = await new Promise<PasskeyBridgeOutcome>((resolve, reject) => {
      const cleanup = () => {
        clearTimeout(timer);
        win.removeEventListener("message", onMessage);
        signal?.removeEventListener("abort", onAbort);
      };
      const onMessage = (event: Event) => {
        const { source, data } = event as MessageEvent;
        if (source !== win || !isRecord(data) || data.channel !== PASSKEY_CHANNEL || data.token !== token) return;
        if (data.type !== "response" || data.id !== id || !isRecord(data.outcome)) return;
        cleanup();
        resolve(data.outcome as PasskeyBridgeOutcome);
      };
      const onAbort = () => {
        cleanup();
        win.postMessage({ channel: PASSKEY_CHANNEL, token, type: "cancel", id }, target);
        reject(signal?.reason);
      };
      const timer = setTimeout(() => {
        cleanup();
        reject(new DOMException("The operation either timed out or was not allowed.", "NotAllowedError"));
      }, timeoutMs + 1000);
      win.addEventListener("message", onMessage);
      signal?.addEventListener("abort", onAbort);
      win.postMessage(
        { channel: PASSKEY_CHANNEL, token, type: "request", id, operation, request: classification.request, timeoutMs },
        target,
      );
    });
    if (outcome.kind === "native") return fallback();
    const checked = outcome.kind === "credential" ? credentialOutcome(operation, outcome.value) : outcome;
    if (checked.kind === "error") throw new DOMException("The operation either timed out or was not allowed.", checked.name);
    return checked.operation === "create" ? registrationCredential(checked.value) : assertionCredential(checked.value);
  }

  return {
    create: (options?: CredentialCreationOptions) =>
      call("create", options, classifyCreateOptions(options)) as Promise<Credential | PageCredential | null>,
    get: (options?: CredentialRequestOptions) =>
      call("get", options, classifyGetOptions(options)) as Promise<Credential | PageCredential | null>,
  };
}

export function offerPasskeyToken(win: EventTarget, token: string): void {
  const announce = () => {
    if (!win.dispatchEvent(new CustomEvent(PASSKEY_TOKEN, { detail: token, cancelable: true })))
      win.removeEventListener(PASSKEY_HELLO, announce);
  };
  win.addEventListener(PASSKEY_HELLO, announce);
  announce();
}

export function installPasskeyHook(win: Window & typeof globalThis): void {
  const container = win.CredentialsContainer?.prototype;
  const credentials = win.navigator.credentials;
  if (!container || !credentials || typeof win.PublicKeyCredential !== "function") return;
  const { create, get } = container;
  const native: NativeCredentials = {
    create: (options) => create.call(credentials, options),
    get: (options) => get.call(credentials, options),
  };
  let client: ReturnType<typeof passkeyClient> | null = null;
  const onToken = (event: Event) => {
    const token = (event as CustomEvent).detail;
    if (client || typeof token !== "string") return;
    client = passkeyClient(token, win as unknown as BridgeWindow, native);
    event.preventDefault();
    win.removeEventListener(PASSKEY_TOKEN, onToken);
  };
  win.addEventListener(PASSKEY_TOKEN, onToken);
  win.dispatchEvent(new CustomEvent(PASSKEY_HELLO));
  const hook = {
    create(options?: CredentialCreationOptions) {
      return client ? client.create(options) : native.create(options);
    },
    get(options?: CredentialRequestOptions) {
      return client ? client.get(options) : native.get(options);
    },
  };
  for (const name of ["create", "get"] as const)
    Object.defineProperty(container, name, { ...Object.getOwnPropertyDescriptor(container, name), value: hook[name] });
}
