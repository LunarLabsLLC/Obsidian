const api = globalThis.browser ?? chrome;
const kinds = new Set(["create", "get", "cancel"]);
const tag = (value) => Object.prototype.toString.call(value);
const isBytes = (value) => tag(value) === "[object ArrayBuffer]" || ArrayBuffer.isView(value);
const b64 = (value) => {
  const bytes = tag(value) === "[object ArrayBuffer]" ? new Uint8Array(value) : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const plain = (value) => {
  if (isBytes(value)) return { $b64: b64(value) };
  if (Array.isArray(value)) return value.map(plain);
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, plain(v)]));
  return value;
};

async function policyAllows(kind) {
  const feature = `publickey-credentials-${kind}`;
  if (document.featurePolicy?.allowsFeature) return { allowed: document.featurePolicy.allowsFeature(feature), probe: "featurePolicy" };
  const publicKey = { challenge: new Uint8Array(16) };
  if (kind === "create") Object.assign(publicKey, { rp: { name: "probe", id: "probe.invalid" }, user: { id: new Uint8Array(1), name: "probe", displayName: "probe" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] });
  else publicKey.rpId = "probe.invalid";
  try {
    await navigator.credentials[kind]({ publicKey });
    return { allowed: false, probe: "resolved" };
  } catch (error) {
    return { allowed: error?.name === "SecurityError", probe: `${error?.name}: ${error?.message}` };
  }
}

function sameOriginWithAncestors() {
  try {
    for (let w = window; w !== w.parent; w = w.parent) if (w.parent.location.origin !== location.origin) return false;
    return true;
  } catch {
    return false;
  }
}

function send(message) {
  return new Promise((resolve) => {
    const port = api.runtime.connect({ name: "webauthn" });
    port.onMessage.addListener((reply) => {
      resolve(reply);
      port.disconnect();
    });
    port.onDisconnect.addListener(() => resolve({ error: "NotAllowedError", message: String(api.runtime.lastError?.message ?? port.error?.message ?? "background disconnected") }));
    port.postMessage(message);
  });
}

window.addEventListener("message", async (event) => {
  if (event.source !== window || event.data?.s4 !== "request") return;
  const activation = navigator.userActivation?.isActive ?? false;
  const { id, kind } = event.data;
  if (typeof id !== "string" || !kinds.has(kind)) return;
  const reply = (body) => window.postMessage({ s4: "reply", id, reply: body }, location.origin);
  if (kind === "create" && !activation && !sameOriginWithAncestors()) {
    api.runtime.sendMessage({ type: "policy-refused", kind, probe: "cross-origin create without transient activation" }).catch(() => {});
    return reply({ error: "NotAllowedError", message: "A cross-origin create needs transient user activation." });
  }
  const policy = kind === "cancel" ? { allowed: true } : await policyAllows(kind);
  if (!policy.allowed) {
    api.runtime.sendMessage({ type: "policy-refused", kind, probe: policy.probe }).catch(() => {});
    return reply({ error: "NotAllowedError", message: "The operation is not allowed by the document's permissions policy." });
  }
  try {
    reply(await send({ type: "webauthn", id, kind, publicKey: plain(event.data.publicKey), extra: plain(event.data.extra) }));
  } catch (error) {
    reply({ error: "NotAllowedError", message: String(error?.message ?? error) });
  }
});
