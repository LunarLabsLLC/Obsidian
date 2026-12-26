import { afterEach, describe, expect, mock, test } from "bun:test";
import {
  type BridgeWindow,
  installPasskeyHook,
  offerPasskeyToken,
  PASSKEY_CHANNEL,
  PASSKEY_HELLO,
  PASSKEY_TOKEN,
  passkeyClient,
  startPasskeyBridge,
} from "../../../src/content/passkey-bridge.ts";
import type { PageRequest } from "../../../src/shared/messages.ts";

class FakeWindow extends EventTarget implements BridgeWindow {
  isSecureContext = true;
  origin = "https://example.com";
  top: unknown = this;
  parent: BridgeWindow | null = this;
  postMessage(message: unknown) {
    queueMicrotask(() => this.deliver(message));
  }
  deliver(data: unknown, source: unknown = this) {
    this.dispatchEvent(Object.assign(new Event("message"), { data, source }));
  }
}

const registration = {
  itemId: "item",
  credentialId: "AQID",
  clientDataJSON: "e30",
  attestationObject: "AA",
  authenticatorData: "AA",
  publicKeyDer: "AA",
};

const createOptions = (extra: Partial<CredentialCreationOptions> = {}): CredentialCreationOptions => ({
  publicKey: {
    challenge: new Uint8Array([1, 2, 3, 4]),
    rp: { name: "Example" },
    user: { id: new Uint8Array([9, 9]), name: "ada", displayName: "Ada" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
  },
  ...extra,
});

const getOptions = (extra: Partial<CredentialRequestOptions> = {}): CredentialRequestOptions => ({
  publicKey: { challenge: new Uint8Array([1, 2, 3, 4]) },
  ...extra,
});

const nativeCredential = { id: "native", type: "public-key" } as Credential;
const tick = () => new Promise((resolve) => setTimeout(resolve, 0));
const stops: (() => void)[] = [];

function setup(answer: (message: PageRequest) => Promise<unknown>) {
  const win = new FakeWindow();
  const send = mock(answer);
  const native = { create: mock(async () => nativeCredential), get: mock(async () => nativeCredential) };
  const bridge = startPasskeyBridge(win, send);
  stops.push(bridge.stop);
  return { win, send, native, bridge, client: passkeyClient(bridge.token, win, native) };
}

const sent = (send: { mock: { calls: PageRequest[][] } }) => send.mock.calls.map(([message]) => message.kind);

function request(token: string, extra: Record<string, unknown> = {}) {
  return {
    channel: PASSKEY_CHANNEL,
    token,
    type: "request",
    id: "0123456789abcdef0123456789abcdef",
    operation: "get",
    request: { challenge: "AQIDBA", allowCredentials: [], verificationRequired: false },
    timeoutMs: 1000,
    ...extra,
  };
}

afterEach(() => {
  for (const stop of stops.splice(0)) stop();
});

describe("passkey bridge", () => {
  test("a valid creation reaches the background without any page origin and returns a credential", async () => {
    const { send, client, native } = setup(async () => ({ ok: true, value: registration }));
    const created = (await client.create(createOptions())) as PublicKeyCredential;
    expect(created.id).toBe("AQID");
    expect(new Uint8Array(created.rawId)).toEqual(new Uint8Array([1, 2, 3]));
    expect(JSON.stringify(created.toJSON())).not.toContain("item");
    expect(send.mock.calls[0][0]).toEqual({
      kind: "page:passkey",
      operation: "create",
      request: { challenge: "AQIDBA", userHandle: "CQk", username: "ada", algorithms: [-7], exclude: [], verificationRequired: false },
    });
    expect(native.create).not.toHaveBeenCalled();
  });

  test("an assertion comes back as a credential with the stored user handle", async () => {
    const assertion = { credentialId: "AQID", clientDataJSON: "e30", authenticatorData: "AA", signature: "MEU", userHandle: "CQk" };
    const { client } = setup(async () => ({ ok: true, value: assertion }));
    const got = (await client.get(getOptions())) as PublicKeyCredential;
    const response = got.response as AuthenticatorAssertionResponse;
    expect(new Uint8Array(response.userHandle as ArrayBuffer)).toEqual(new Uint8Array([9, 9]));
    expect(got.toJSON()).toMatchObject({ id: "AQID", response: { signature: "MEU", userHandle: "CQk" } });
  });

  test("a malformed background credential is refused without the native fallback", async () => {
    for (const value of [null, { ...registration, publicKeyDer: undefined }, { ...registration, clientDataJSON: "not base64!" }]) {
      const { client, native } = setup(async () => ({ ok: true, value }));
      await expect(client.create(createOptions())).rejects.toMatchObject({ name: "NotAllowedError" });
      expect(native.create).not.toHaveBeenCalled();
    }
  });

  test("a forged page response with a malformed credential is refused", async () => {
    const win = new FakeWindow();
    const token = "a".repeat(32);
    win.addEventListener("message", (event) => {
      const { data } = event as MessageEvent;
      if (data.type !== "request") return;
      win.deliver({ channel: PASSKEY_CHANNEL, token, type: "response", id: data.id, outcome: { kind: "credential", value: { id: 1 } } });
    });
    const native = { create: mock(async () => nativeCredential), get: mock(async () => nativeCredential) };
    await expect(passkeyClient(token, win, native).get(getOptions())).rejects.toMatchObject({ name: "NotAllowedError" });
    expect(native.get).not.toHaveBeenCalled();
  });

  test("each bridge gets its own random token", () => {
    const first = setup(async () => null).bridge.token;
    const second = setup(async () => null).bridge.token;
    expect(first).toMatch(/^[0-9a-f]{32}$/);
    expect(first).not.toBe(second);
  });

  test("requests without publicKey go straight to the native API", async () => {
    const { send, client, native } = setup(async () => null);
    expect(await client.get({ mediation: "optional" })).toBe(nativeCredential);
    expect(await client.get(getOptions({ mediation: "conditional" }))).toBe(nativeCredential);
    expect(native.get).toHaveBeenCalledTimes(2);
    expect(send).not.toHaveBeenCalled();
  });

  test("malformed options throw a TypeError without forwarding", async () => {
    const { send, client } = setup(async () => null);
    await expect(client.get({ publicKey: { challenge: "x" } as unknown as PublicKeyCredentialRequestOptions })).rejects.toBeInstanceOf(
      TypeError,
    );
    expect(send).not.toHaveBeenCalled();
  });

  test("a wrong token, foreign source or malformed message is ignored", async () => {
    const { win, send, bridge } = setup(async () => null);
    win.deliver(request("f".repeat(32)));
    win.deliver(request(bridge.token), new FakeWindow());
    win.deliver(request(bridge.token, { origin: "https://evil.example" }));
    win.deliver(request(bridge.token, { request: { challenge: "AQIDBA", origin: "https://evil.example" } }));
    win.deliver(request(bridge.token, { operation: "delete" }));
    win.deliver(request(bridge.token, { id: "short" }));
    win.deliver(request(bridge.token, { timeoutMs: "soon" }));
    win.deliver(request(bridge.token, { request: { challenge: "not base64!" } }));
    win.deliver("hello");
    await tick();
    expect(send).not.toHaveBeenCalled();
    win.deliver(request(bridge.token));
    await tick();
    expect(sent(send)).toEqual(["page:passkey"]);
  });

  test("a locked vault, a declined request or no match falls back to the native API", async () => {
    for (const error of ["locked", "denied", "no-credentials"]) {
      const { client, native } = setup(async () => ({ ok: false, error }));
      expect(await client.get(getOptions())).toBe(nativeCredential);
      expect(native.get).toHaveBeenCalledTimes(1);
    }
  });

  test("a ceremony the vault cancels does not say why", async () => {
    for (const reason of ["vault-locked", "timeout", "navigation"]) {
      const { client } = setup(async () => ({ ok: false, error: "cancelled", reason }));
      await expect(client.get(getOptions())).rejects.toMatchObject({ name: "NotAllowedError" });
    }
  });

  test("a second request cancels the first one in the background", async () => {
    let first = true;
    const { send, client } = setup((message) => {
      if (message.kind !== "page:passkey") return Promise.resolve(null);
      if (!first) return Promise.resolve({ ok: false, error: "no-credentials" });
      first = false;
      return new Promise(() => undefined);
    });
    const dropped = client.get(getOptions());
    await tick();
    expect(await client.get(getOptions())).toBe(nativeCredential);
    await expect(dropped).rejects.toMatchObject({ name: "AbortError" });
    expect(sent(send)).toEqual(["page:passkey", "page:passkey-cancel", "page:passkey"]);
  });

  test("an existing passkey is reported as InvalidStateError", async () => {
    const { client, native } = setup(async () => ({ ok: false, error: "excluded" }));
    await expect(client.create(createOptions())).rejects.toMatchObject({ name: "InvalidStateError" });
    expect(native.create).not.toHaveBeenCalled();
  });

  test("a frame the policy denies falls back to the native API without reaching the background", async () => {
    const { win, send, client, native } = setup(async () => null);
    win.isSecureContext = false;
    expect(await client.get(getOptions())).toBe(nativeCredential);
    expect(native.get).toHaveBeenCalledTimes(1);
    expect(send).not.toHaveBeenCalled();
  });

  test("aborting the signal cancels the ceremony", async () => {
    const { send, client } = setup((message) => (message.kind === "page:passkey" ? new Promise(() => undefined) : Promise.resolve(null)));
    const controller = new AbortController();
    const pending = client.get(getOptions({ signal: controller.signal }));
    await tick();
    controller.abort();
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    await tick();
    expect(sent(send)).toEqual(["page:passkey", "page:passkey-cancel"]);
  });

  test("an already aborted signal never reaches the bridge", async () => {
    const { send, client } = setup(async () => null);
    await expect(client.get(getOptions({ signal: AbortSignal.abort() }))).rejects.toMatchObject({ name: "AbortError" });
    expect(send).not.toHaveBeenCalled();
  });

  test("pagehide cancels the ceremony", async () => {
    const { win, send, client } = setup((message) =>
      message.kind === "page:passkey" ? new Promise(() => undefined) : Promise.resolve(null),
    );
    const pending = client.create(createOptions());
    await tick();
    win.dispatchEvent(new Event("pagehide"));
    await expect(pending).rejects.toMatchObject({ name: "AbortError" });
    expect(sent(send)).toEqual(["page:passkey", "page:passkey-cancel"]);
  });

  test("the timeout cancels the ceremony with NotAllowedError", async () => {
    const { send, client } = setup((message) => (message.kind === "page:passkey" ? new Promise(() => undefined) : Promise.resolve(null)));
    const options = getOptions();
    (options.publicKey as PublicKeyCredentialRequestOptions).timeout = 20;
    await expect(client.get(options)).rejects.toMatchObject({ name: "NotAllowedError" });
    expect(sent(send)).toEqual(["page:passkey", "page:passkey-cancel"]);
  });

  test("a stopped bridge no longer answers", async () => {
    const { win, send, bridge } = setup(async () => null);
    bridge.stop();
    win.deliver(request(bridge.token));
    await tick();
    expect(send).not.toHaveBeenCalled();
  });
});

describe("passkey page hook", () => {
  function page() {
    const win = new FakeWindow();
    const create = mock(async () => nativeCredential);
    const get = mock(async () => nativeCredential);
    class CredentialsContainer {}
    Object.defineProperties(CredentialsContainer.prototype, {
      create: { value: create, writable: true, configurable: true, enumerable: true },
      get: { value: get, writable: true, configurable: true, enumerable: true },
    });
    const credentials = new CredentialsContainer() as globalThis.CredentialsContainer;
    Object.assign(win, { CredentialsContainer, PublicKeyCredential: () => undefined, navigator: { credentials } });
    return { win, credentials, native: { create, get }, hooked: win as unknown as Window & typeof globalThis };
  }

  function bridge(win: FakeWindow) {
    const send = mock(async (_message: PageRequest): Promise<unknown> => ({ ok: true, value: registration }));
    const started = startPasskeyBridge(win, send);
    stops.push(started.stop);
    offerPasskeyToken(win, started.token);
    return send;
  }

  test("calls stay native until the content script hands over its token", async () => {
    const { win, credentials, native, hooked } = page();
    installPasskeyHook(hooked);
    expect(await credentials.create(createOptions())).toBe(nativeCredential);
    expect(native.create).toHaveBeenCalledTimes(1);
    const send = bridge(win);
    const created = (await credentials.create(createOptions())) as PublicKeyCredential;
    expect(created.id).toBe("AQID");
    expect(sent(send)).toEqual(["page:passkey"]);
    expect(native.create).toHaveBeenCalledTimes(1);
  });

  test("a hook that loads after the content script asks for the token", async () => {
    const { win, credentials, native, hooked } = page();
    const send = bridge(win);
    installPasskeyHook(hooked);
    expect(((await credentials.create(createOptions())) as PublicKeyCredential).id).toBe("AQID");
    expect(sent(send)).toEqual(["page:passkey"]);
    expect(native.create).not.toHaveBeenCalled();
  });

  for (const first of ["hook", "content script"])
    test(`a page that asks later gets no token when the ${first} loaded first`, () => {
      const { win, hooked } = page();
      if (first === "hook") installPasskeyHook(hooked);
      bridge(win);
      if (first !== "hook") installPasskeyHook(hooked);
      const heard = mock(() => undefined);
      win.addEventListener(PASSKEY_TOKEN, heard);
      win.dispatchEvent(new CustomEvent(PASSKEY_HELLO));
      expect(heard).not.toHaveBeenCalled();
    });

  test("only create and get are replaced, keeping their property flags, and other calls reach the native API", async () => {
    const { win, credentials, native, hooked } = page();
    const before = Object.keys(win);
    installPasskeyHook(hooked);
    expect(Object.keys(win)).toEqual(before);
    const proto = Object.getPrototypeOf(credentials);
    expect(Object.getOwnPropertyNames(proto).sort()).toEqual(["constructor", "create", "get"]);
    for (const name of ["create", "get"]) {
      expect(Object.getOwnPropertyDescriptor(proto, name)).toMatchObject({ writable: true, configurable: true, enumerable: true });
    }
    bridge(win);
    expect(await credentials.get({ mediation: "optional" })).toBe(nativeCredential);
    expect(native.get).toHaveBeenCalledTimes(1);
  });

  test("a page without the credentials API is left alone", () => {
    const { win, credentials, hooked } = page();
    Object.assign(win, { PublicKeyCredential: undefined });
    const proto = Object.getPrototypeOf(credentials);
    const create = proto.create;
    installPasskeyHook(hooked);
    expect(proto.create).toBe(create);
  });
});
