import { encodeCBOR } from "@levischuck/tiny-cbor";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";

const api = globalThis.browser ?? chrome;
const instanceId = crypto.randomUUID();
const startedAt = Date.now();
const aaguid = Uint8Array.from([0x0b, 0x51, 0xd1, 0xa4, 0x5f, 0x2e, 0x4c, 0x3a, 0x9e, 0x11, 0x54, 0x34, 0x6d, 0x76, 0x33, 0x01]);
const pending = new Map();
let memoryUnlocked = false;
let nativePort = null;
const tally = { webauthn: 0, policyRefused: 0, forgedApprovals: 0 };
const refusals = [];

const b64 = (bytes) => {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};
const unb64 = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const bytesOf = (value) => (value && typeof value.$b64 === "string" ? unb64(value.$b64) : null);
const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
const concat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) out.set(part, (offset += part.length) - part.length);
  return out;
};
const u32 = (n) => Uint8Array.of(n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255);
const fail = (error, message) => ({ error, message });

const boot = (async () => {
  const { boots = 0, log = [] } = await api.storage.local.get(["boots", "log"]);
  await api.storage.local.set({ boots: boots + 1, log: [...log, { instanceId, startedAt }].slice(-50) });
  const { vault } = await api.storage.local.get("vault");
  if (!vault) {
    const other = p256.keygen();
    await api.storage.local.set({
      vault: {
        credentials: [{ rpId: "bank.example", credentialId: b64(crypto.getRandomValues(new Uint8Array(16))), userHandle: b64(new TextEncoder().encode("canary-user-handle")), userName: "canary-user@bank.example", secretKey: hex(other.secretKey) }],
        notes: [{ title: "canary", secret: `CANARY-SECRET-${hex(crypto.getRandomValues(new Uint8Array(8)))}` }],
      },
    });
  }
})();

async function vault() {
  await boot;
  return (await api.storage.local.get("vault")).vault;
}

function senderOrigin(sender) {
  try {
    const origin = new URL(sender.url).origin;
    return origin === "null" ? null : origin;
  } catch {
    return null;
  }
}

function topOrigin(sender) {
  try {
    return new URL(sender.tab?.url).origin;
  } catch {
    return null;
  }
}

const isIp = (host) => /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[");

function checkRpId(origin, rpId) {
  const { hostname, protocol } = new URL(origin);
  if (protocol !== "https:" && hostname !== "localhost" && !hostname.endsWith(".localhost")) return "SecurityError";
  if (isIp(hostname) || isIp(rpId)) return "SecurityError";
  if (rpId !== hostname && !hostname.endsWith(`.${rpId}`)) return "SecurityError";
  if (!rpId.includes(".") && rpId !== "localhost") return "SecurityError";
  return null;
}

function isExtensionPage(sender, page) {
  return sender.id === api.runtime.id && typeof sender.url === "string" && sender.url.startsWith(api.runtime.getURL(page));
}

async function unlocked() {
  if (memoryUnlocked) return true;
  return Boolean((await api.storage.session.get("unlocked")).unlocked);
}

async function startRequest(message, sender) {
  await boot;
  if (message.kind === "cancel") {
    for (const request of pending.values()) if (request.pageId === message.id && request.tabId === sender.tab?.id && request.frameId === sender.frameId) request.decide({ approved: false });
    return { ok: true };
  }
  tally.webauthn++;
  const origin = senderOrigin(sender);
  if (!origin) return fail("NotAllowedError", "no origin");
  if (!(await unlocked())) return fail("NotAllowedError", "locked");
  const { kind, publicKey } = message;
  const challenge = bytesOf(publicKey?.challenge);
  if (!challenge) return fail("TypeError", "challenge");
  const hostname = new URL(origin).hostname;
  const rpId = kind === "create" ? publicKey.rp?.id ?? hostname : publicKey.rpId ?? hostname;
  const rpError = checkRpId(origin, rpId);
  if (rpError) return fail(rpError, `rpId ${rpId} not valid for ${origin}`);
  const top = topOrigin(sender);
  const request = { kind, origin, rpId, challenge, crossOrigin: sender.frameId !== 0 && top !== origin, topOrigin: top, frameId: sender.frameId, tabId: sender.tab?.id, pageId: message.id };
  if (kind === "create") {
    if (!publicKey.pubKeyCredParams?.some((p) => p.alg === -7)) return fail("NotSupportedError", "ES256 only");
    request.user = { id: bytesOf(publicKey.user?.id), name: String(publicKey.user?.name ?? ""), displayName: String(publicKey.user?.displayName ?? "") };
    if (!request.user.id) return fail("TypeError", "user.id");
  } else {
    const allowed = (publicKey.allowCredentials ?? []).map((c) => b64(bytesOf(c.id) ?? new Uint8Array()));
    const candidates = (await vault()).credentials.filter((c) => c.rpId === rpId && (allowed.length === 0 || allowed.includes(c.credentialId)));
    if (candidates.length === 0) return fail("NotAllowedError", "no credential");
    request.candidates = candidates.map((c) => c.credentialId);
  }
  const requestId = b64(crypto.getRandomValues(new Uint8Array(16)));
  const decision = new Promise((resolve) => (request.decide = resolve));
  pending.set(requestId, request);
  try {
    await api.windows.create({ url: api.runtime.getURL(`approve.html#${requestId}`), type: "popup", width: 420, height: 360 });
  } catch {
    await api.tabs.create({ url: api.runtime.getURL(`approve.html#${requestId}`) });
  }
  const choice = await decision;
  pending.delete(requestId);
  if (!choice.approved) return fail("NotAllowedError", "declined");
  return kind === "create" ? register(request) : assert(request, choice.credentialId);
}

async function register(request) {
  const { secretKey } = p256.keygen();
  const point = p256.getPublicKey(secretKey, false);
  const credentialId = crypto.getRandomValues(new Uint8Array(16));
  const cose = encodeCBOR(new Map([[1, 2], [3, -7], [-1, 1], [-2, point.slice(1, 33)], [-3, point.slice(33, 65)]]));
  const authenticatorData = concat(sha256(new TextEncoder().encode(request.rpId)), Uint8Array.of(0x5d), u32(0), aaguid, Uint8Array.of(0, credentialId.length), credentialId, cose);
  const attestationObject = encodeCBOR(new Map([["fmt", "none"], ["attStmt", new Map()], ["authData", authenticatorData]]));
  const clientDataJSON = clientData("webauthn.create", request);
  const store = await vault();
  store.credentials.push({ rpId: request.rpId, credentialId: b64(credentialId), userHandle: b64(request.user.id), userName: request.user.name, secretKey: hex(secretKey) });
  await api.storage.local.set({ vault: store });
  return { id: b64(credentialId), clientDataJSON: b64(clientDataJSON), attestationObject: b64(attestationObject), authenticatorData: b64(authenticatorData) };
}

async function assert(request, credentialId) {
  const credential = (await vault()).credentials.find((c) => c.credentialId === credentialId && c.rpId === request.rpId && request.candidates.includes(c.credentialId));
  if (!credential) return fail("NotAllowedError", "unknown credential");
  const authenticatorData = concat(sha256(new TextEncoder().encode(request.rpId)), Uint8Array.of(0x1d), u32(0));
  const clientDataJSON = clientData("webauthn.get", request);
  const secretKey = Uint8Array.from(credential.secretKey.match(/../g), (h) => parseInt(h, 16));
  const signature = p256.sign(concat(authenticatorData, sha256(clientDataJSON)), secretKey, { prehash: true, format: "der" });
  return { id: credential.credentialId, clientDataJSON: b64(clientDataJSON), authenticatorData: b64(authenticatorData), signature: b64(signature), userHandle: credential.userHandle };
}

function clientData(type, request) {
  const data = { type, challenge: b64(request.challenge), origin: request.origin, crossOrigin: request.crossOrigin };
  if (request.crossOrigin && request.topOrigin) data.topOrigin = request.topOrigin;
  return new TextEncoder().encode(JSON.stringify(data));
}

async function approvalView(requestId) {
  const request = pending.get(requestId);
  if (!request) return { missing: true };
  const accounts = request.kind === "get" ? (await vault()).credentials.filter((c) => request.candidates.includes(c.credentialId)).map((c) => ({ credentialId: c.credentialId, userName: c.userName })) : [];
  return { kind: request.kind, origin: request.origin, topOrigin: request.topOrigin, rpId: request.rpId, user: request.user?.name, accounts };
}

async function native(message) {
  const host = message.host ?? "gg.scala.obsidian.s4spike";
  const started = performance.now();
  return new Promise((resolve) => {
    let port;
    try {
      port = api.runtime.connectNative(host);
    } catch (error) {
      return resolve({ ok: false, error: String(error?.message ?? error) });
    }
    const nonce = b64(crypto.getRandomValues(new Uint8Array(12)));
    port.onMessage.addListener((reply) => {
      resolve({ ok: reply.nonce === nonce, reply, ms: Math.round(performance.now() - started) });
      if (message.hold) nativePort = port;
      else port.disconnect();
    });
    port.onDisconnect.addListener(() => resolve({ ok: false, error: String(api.runtime.lastError?.message ?? port.error?.message ?? "disconnected") }));
    port.postMessage({ type: "ping", nonce });
  });
}

async function debug(message) {
  await boot;
  switch (message.type) {
    case "status": {
      const { boots, log } = await api.storage.local.get(["boots", "log"]);
      const session = await api.storage.session.get("unlocked");
      return { instanceId, startedAt, boots, log, memoryUnlocked, sessionUnlocked: Boolean(session.unlocked), pending: pending.size, tally, refusals, nativeHeld: Boolean(nativePort) };
    }
    case "unlock":
      if (message.mode === "memory") memoryUnlocked = true;
      else await api.storage.session.set({ unlocked: true });
      return { ok: true };
    case "lock":
      memoryUnlocked = false;
      await api.storage.session.remove("unlocked");
      return { ok: true };
    case "secrets":
      return { vault: await vault() };
    case "native":
      return native(message);
    case "native-release":
      nativePort?.disconnect();
      nativePort = null;
      return { ok: true };
    default:
      return { error: "unknown" };
  }
}

api.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const respond = (promise) => {
    promise.then(sendResponse, (error) => sendResponse(fail("NotAllowedError", String(error?.message ?? error))));
    return true;
  };
  if (sender.id !== api.runtime.id) return false;
  if (message?.type === "policy-refused" && sender.tab) {
    tally.policyRefused++;
    refusals.push({ kind: message.kind, probe: String(message.probe).slice(0, 200), url: sender.url, frameId: sender.frameId });
    return false;
  }
  if (message?.type === "approval-view" && isExtensionPage(sender, "approve.html")) return respond(approvalView(message.requestId));
  if (message?.type === "decide") {
    const request = pending.get(message.requestId);
    if (!isExtensionPage(sender, "approve.html") || !request) {
      tally.forgedApprovals++;
      return false;
    }
    request.decide({ approved: Boolean(message.approved), credentialId: message.credentialId });
    sendResponse({ ok: true });
    return false;
  }
  if (isExtensionPage(sender, "debug.html")) return respond(debug(message));
  return false;
});

api.runtime.onConnect.addListener((port) => {
  const sender = port.sender;
  if (port.name !== "webauthn" || sender?.id !== api.runtime.id || !sender.tab || sender.url?.startsWith(api.runtime.getURL(""))) return port.disconnect();
  const mine = new Set();
  port.onMessage.addListener((message) => {
    if (message?.type !== "webauthn") return;
    mine.add(message.id);
    startRequest(message, sender).then((reply) => port.postMessage(reply), (error) => port.postMessage(fail("NotAllowedError", String(error?.message ?? error))));
  });
  port.onDisconnect.addListener(() => {
    for (const request of pending.values()) if (mine.has(request.pageId) && request.tabId === sender.tab?.id && request.frameId === sender.frameId) request.decide({ approved: false });
  });
});

api.runtime.onInstalled.addListener(() => api.tabs.create({ url: api.runtime.getURL("debug.html") }));
