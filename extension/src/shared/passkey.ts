export interface NormalizedRegister {
  challenge: string;
  userHandle: string;
  username: string;
  algorithms: number[];
  exclude: string[];
  verificationRequired: boolean;
}

export interface NormalizedAssert {
  challenge: string;
  allowCredentials: string[];
  verificationRequired: boolean;
}

const MAX_CHALLENGE_BYTES = 4096;
const MAX_USER_HANDLE_BYTES = 64;
const MAX_CREDENTIAL_ID_BYTES = 1023;
const MAX_USERNAME_LEN = 4096;
export const MAX_RP_ID_LEN = 253;
const MAX_ALGORITHMS = 64;
const MAX_CREDENTIAL_LIST = 256;
const BASE64URL = /^[A-Za-z0-9_-]+$/;

export function randomId(): string {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function isBase64Url(value: unknown, maxBytes: number): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length % 4 === 1) return false;
  if (!BASE64URL.test(value)) return false;
  const bytes = Math.floor((value.length * 3) / 4);
  return bytes >= 1 && bytes <= maxBytes;
}

function parseCredentialList(value: unknown): string[] | null {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_CREDENTIAL_LIST) return null;
  const list: string[] = [];
  for (const item of value) {
    if (!isBase64Url(item, MAX_CREDENTIAL_ID_BYTES)) return null;
    list.push(item);
  }
  return list;
}

function parseAlgorithms(value: unknown): number[] | null {
  if (!Array.isArray(value) || value.length > MAX_ALGORITHMS) return null;
  const list: number[] = [];
  for (const item of value) {
    if (typeof item !== "number" || !Number.isSafeInteger(item)) return null;
    list.push(item);
  }
  return list;
}

export function parseRegisterRequest(raw: Record<string, unknown>): NormalizedRegister | null {
  if (!isBase64Url(raw.challenge, MAX_CHALLENGE_BYTES)) return null;
  if (!isBase64Url(raw.userHandle, MAX_USER_HANDLE_BYTES)) return null;
  if (typeof raw.username !== "string" || raw.username.length > MAX_USERNAME_LEN) return null;
  const algorithms = parseAlgorithms(raw.algorithms);
  if (!algorithms) return null;
  const exclude = parseCredentialList(raw.exclude);
  if (!exclude) return null;
  if (raw.verificationRequired !== undefined && typeof raw.verificationRequired !== "boolean") return null;
  return {
    challenge: raw.challenge,
    userHandle: raw.userHandle,
    username: raw.username,
    algorithms,
    exclude,
    verificationRequired: raw.verificationRequired === true,
  };
}

export function parseAssertRequest(raw: Record<string, unknown>): NormalizedAssert | null {
  if (!isBase64Url(raw.challenge, MAX_CHALLENGE_BYTES)) return null;
  const allowCredentials = parseCredentialList(raw.allowCredentials);
  if (!allowCredentials) return null;
  if (raw.verificationRequired !== undefined && typeof raw.verificationRequired !== "boolean") return null;
  return {
    challenge: raw.challenge,
    allowCredentials,
    verificationRequired: raw.verificationRequired === true,
  };
}
