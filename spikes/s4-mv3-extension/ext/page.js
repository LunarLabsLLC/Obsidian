(() => {
  const container = navigator.credentials;
  if (!container) return;
  const nativeCreate = container.create.bind(container);
  const nativeGet = container.get.bind(container);
  const post = window.postMessage.bind(window);
  const origin = location.origin;
  const pending = new Map();
  const toBuffer = (value) => (value instanceof ArrayBuffer ? value : value?.buffer ? value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength) : value);
  const fromB64 = (text) => {
    const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
  };
  const toB64 = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

  window.addEventListener("message", (event) => {
    if (event.source !== window || event.data?.s4 !== "reply") return;
    const entry = pending.get(event.data.id);
    if (!entry) return;
    pending.delete(event.data.id);
    const { reply } = event.data;
    if (reply.fallback) return entry.resolve(entry.native());
    if (reply.error) return entry.reject(new DOMException(reply.message ?? reply.error, reply.error));
    entry.resolve(credential(reply));
  });

  function credential(reply) {
    const rawId = fromB64(reply.id);
    const response = {
      clientDataJSON: fromB64(reply.clientDataJSON),
      ...(reply.attestationObject && {
        attestationObject: fromB64(reply.attestationObject),
        getTransports: () => ["internal", "hybrid"],
        getPublicKey: () => null,
        getPublicKeyAlgorithm: () => -7,
        getAuthenticatorData: () => fromB64(reply.authenticatorData),
      }),
      ...(reply.signature && {
        authenticatorData: fromB64(reply.authenticatorData),
        signature: fromB64(reply.signature),
        userHandle: reply.userHandle ? fromB64(reply.userHandle) : null,
      }),
    };
    const responsePrototype = reply.attestationObject ? window.AuthenticatorAttestationResponse : window.AuthenticatorAssertionResponse;
    const result = {
      id: reply.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: Object.setPrototypeOf(Object.defineProperties({}, Object.getOwnPropertyDescriptors(response)), responsePrototype?.prototype ?? Object.prototype),
      getClientExtensionResults: () => ({}),
      toJSON: () => ({ id: reply.id, rawId: reply.id, type: "public-key", authenticatorAttachment: "platform", clientExtensionResults: {}, response: Object.fromEntries(Object.entries(response).filter(([, v]) => v instanceof ArrayBuffer).map(([k, v]) => [k, toB64(v)])) }),
    };
    return Object.setPrototypeOf(Object.defineProperties({}, Object.getOwnPropertyDescriptors(result)), window.PublicKeyCredential?.prototype ?? Object.prototype);
  }

  function serialise(value) {
    if (value instanceof ArrayBuffer || ArrayBuffer.isView(value)) return toBuffer(value);
    if (Array.isArray(value)) return value.map(serialise);
    if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).filter(([k]) => k !== "signal").map(([k, v]) => [k, serialise(v)]));
    return value;
  }

  function request(kind, options, native) {
    if (!options?.publicKey) return native();
    if (options.signal?.aborted) return Promise.reject(options.signal.reason);
    const id = crypto.randomUUID();
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject, native });
      options.signal?.addEventListener("abort", () => {
        if (!pending.delete(id)) return;
        post({ s4: "request", id, kind: "cancel" }, origin);
        reject(options.signal.reason);
      });
      post({ s4: "request", id, kind, publicKey: serialise(options.publicKey), mediation: options.mediation }, origin);
    });
  }

  const shim = {
    create(options) { return request("create", options, () => nativeCreate(options)); },
    get(options) { return request("get", options, () => nativeGet(options)); },
  };
  Object.defineProperty(container, "create", { value: shim.create, configurable: true, writable: true });
  Object.defineProperty(container, "get", { value: shim.get, configurable: true, writable: true });
})();
