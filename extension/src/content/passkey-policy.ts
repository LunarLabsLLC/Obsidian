import {
  isRecord,
  MAX_RP_ID_LEN,
  type NormalizedAssert,
  type NormalizedRegister,
  parseAssertRequest,
  parseRegisterRequest,
} from "../shared/passkey.ts";

export type PasskeyOperation = "create" | "get";

export type PasskeyPolicyDenial =
  | "insecure-context"
  | "opaque-origin"
  | "user-activation-required"
  | "policy-denied"
  | "policy-unavailable";

export type PasskeyRegisterWire = NormalizedRegister & { rpId?: string };
export type PasskeyAssertWire = NormalizedAssert & { rpId?: string };

export type PasskeyOptionsClassification<T> =
  | { kind: "passthrough" }
  | { kind: "invalid"; message: string }
  | { kind: "valid"; request: T; timeoutMs?: number };

interface FeaturePolicyLike {
  allowsFeature?: (feature: string) => boolean;
  features?: () => string[];
}

export interface PasskeyFrame {
  readonly top?: unknown;
  readonly parent?: PasskeyFrame | null;
  readonly origin?: string;
  readonly isSecureContext?: boolean;
  readonly document?: { permissionsPolicy?: FeaturePolicyLike | null; featurePolicy?: FeaturePolicyLike | null };
  readonly navigator?: { userActivation?: { isActive?: boolean } | null };
}

const ES256 = -7;

function policyAllows(frame: PasskeyFrame, feature: string): boolean | null {
  const policy = frame.document?.permissionsPolicy ?? frame.document?.featurePolicy;
  if (typeof policy?.allowsFeature !== "function") return null;
  try {
    if (typeof policy.features === "function" && !policy.features().includes(feature)) return null;
    return policy.allowsFeature(feature) === true;
  } catch {
    return false;
  }
}

function sameOriginWithAncestors(frame: PasskeyFrame, origin: string): boolean {
  try {
    let current = frame;
    for (let depth = 0; depth < 64; depth++) {
      if (current.top === current) return true;
      const parent = current.parent;
      if (!parent || parent === current || parent.origin !== origin) return false;
      current = parent;
    }
    return false;
  } catch {
    return false;
  }
}

export function passkeyPolicyDenial(operation: PasskeyOperation, frame: PasskeyFrame): PasskeyPolicyDenial | null {
  if (frame.isSecureContext !== true) return "insecure-context";
  const origin = frame.origin;
  if (!origin || origin === "null") return "opaque-origin";
  const crossOrigin = !sameOriginWithAncestors(frame, origin);
  if (operation === "create" && crossOrigin && frame.navigator?.userActivation?.isActive !== true) return "user-activation-required";
  const allowed = policyAllows(frame, operation === "create" ? "publickey-credentials-create" : "publickey-credentials-get");
  if (allowed === false) return "policy-denied";
  if (allowed === null && crossOrigin) return "policy-unavailable";
  return null;
}

export function isRpId(value: unknown): value is string | undefined {
  return (
    value === undefined || (typeof value === "string" && value.length > 0 && value.length <= MAX_RP_ID_LEN && !/[\s\p{Cc}]/u.test(value))
  );
}

function base64Url(value: unknown): string | null {
  let bytes: Uint8Array;
  if (value instanceof ArrayBuffer) bytes = new Uint8Array(value);
  else if (ArrayBuffer.isView(value)) bytes = new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  else return null;
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function credentialIds(value: unknown): string[] | null | undefined {
  if (value === undefined) return undefined;
  if (!Array.isArray(value)) return null;
  const ids: string[] = [];
  for (const item of value) {
    if (!isRecord(item) || typeof item.type !== "string") return null;
    const id = base64Url(item.id);
    if (id === null) return null;
    if (item.type === "public-key") ids.push(id);
  }
  return ids;
}

function timeoutOf(value: unknown): { timeoutMs?: number } | null {
  if (value === undefined) return {};
  return typeof value === "number" && Number.isFinite(value) && value > 0 ? { timeoutMs: value } : null;
}

function publicKeyOf(options: unknown): Record<string, unknown> | "passthrough" | null {
  if (!isRecord(options) || options.publicKey === undefined || options.publicKey === null) return "passthrough";
  if (options.mediation === "conditional") return "passthrough";
  return isRecord(options.publicKey) ? options.publicKey : null;
}

export function classifyCreateOptions(options: unknown): PasskeyOptionsClassification<PasskeyRegisterWire> {
  const publicKey = publicKeyOf(options);
  if (publicKey === "passthrough") return { kind: "passthrough" };
  const invalid = { kind: "invalid", message: "The publicKey creation options are not valid." } as const;
  if (!publicKey) return invalid;
  const rp = publicKey.rp;
  const user = publicKey.user;
  const selection = publicKey.authenticatorSelection ?? {};
  if (!isRecord(rp) || typeof rp.name !== "string" || !isRpId(rp.id)) return invalid;
  if (!isRecord(user) || typeof user.name !== "string" || typeof user.displayName !== "string") return invalid;
  if (!isRecord(selection) || !Array.isArray(publicKey.pubKeyCredParams)) return invalid;
  const algorithms: unknown[] = [];
  for (const param of publicKey.pubKeyCredParams) {
    if (!isRecord(param) || typeof param.type !== "string") return invalid;
    if (param.type === "public-key") algorithms.push(param.alg);
  }
  const exclude = credentialIds(publicKey.excludeCredentials);
  const timeout = timeoutOf(publicKey.timeout);
  if (exclude === null || timeout === null) return invalid;
  const parsed = parseRegisterRequest({
    challenge: base64Url(publicKey.challenge),
    userHandle: base64Url(user.id),
    username: user.name,
    algorithms,
    exclude,
    verificationRequired: selection.userVerification === "required",
  });
  if (!parsed) return invalid;
  if (selection.authenticatorAttachment === "cross-platform") return { kind: "passthrough" };
  if (parsed.algorithms.length > 0 && !parsed.algorithms.includes(ES256)) return { kind: "passthrough" };
  return { kind: "valid", request: rp.id === undefined ? parsed : { ...parsed, rpId: rp.id }, ...timeout };
}

export function classifyGetOptions(options: unknown): PasskeyOptionsClassification<PasskeyAssertWire> {
  const publicKey = publicKeyOf(options);
  if (publicKey === "passthrough") return { kind: "passthrough" };
  const invalid = { kind: "invalid", message: "The publicKey request options are not valid." } as const;
  if (!publicKey || !isRpId(publicKey.rpId)) return invalid;
  const allowCredentials = credentialIds(publicKey.allowCredentials);
  const timeout = timeoutOf(publicKey.timeout);
  if (allowCredentials === null || timeout === null) return invalid;
  const parsed = parseAssertRequest({
    challenge: base64Url(publicKey.challenge),
    allowCredentials,
    verificationRequired: publicKey.userVerification === "required",
  });
  if (!parsed) return invalid;
  return { kind: "valid", request: publicKey.rpId === undefined ? parsed : { ...parsed, rpId: publicKey.rpId }, ...timeout };
}
