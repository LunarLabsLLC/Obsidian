import { isBase64Url, isRecord } from "../shared/passkey.ts";

const ES256 = -7;
const MAX_FIELD_BYTES = 64 * 1024;
const TRANSPORTS = ["internal"];
const REGISTRATION_FIELDS = ["credentialId", "clientDataJSON", "attestationObject", "authenticatorData", "publicKeyDer"] as const;
const ASSERTION_FIELDS = ["credentialId", "clientDataJSON", "authenticatorData", "signature", "userHandle"] as const;

export type PageRegistration = Record<(typeof REGISTRATION_FIELDS)[number], string>;
export type PageAssertion = Record<(typeof ASSERTION_FIELDS)[number], string>;

function pick<K extends string>(value: unknown, fields: readonly K[]): Record<K, string> | null {
  if (!isRecord(value)) return null;
  const picked = {} as Record<K, string>;
  for (const field of fields) {
    const entry = value[field];
    if (!isBase64Url(entry, MAX_FIELD_BYTES)) return null;
    picked[field] = entry;
  }
  return picked;
}

export const pageRegistration = (value: unknown): PageRegistration | null => pick(value, REGISTRATION_FIELDS);
export const pageAssertion = (value: unknown): PageAssertion | null => pick(value, ASSERTION_FIELDS);

function buffer(value: string): ArrayBuffer {
  const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  return bytes.buffer;
}

function credential(id: string, response: object, responseJSON: () => object) {
  return {
    id,
    rawId: buffer(id),
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    getClientExtensionResults: () => ({}),
    toJSON: () => ({
      id,
      rawId: id,
      type: "public-key",
      authenticatorAttachment: "platform",
      response: responseJSON(),
      clientExtensionResults: {},
    }),
  };
}

export function registrationCredential(value: PageRegistration) {
  return credential(
    value.credentialId,
    {
      clientDataJSON: buffer(value.clientDataJSON),
      attestationObject: buffer(value.attestationObject),
      getAuthenticatorData: () => buffer(value.authenticatorData),
      getPublicKey: () => buffer(value.publicKeyDer),
      getPublicKeyAlgorithm: () => ES256,
      getTransports: () => [...TRANSPORTS],
    },
    () => ({
      clientDataJSON: value.clientDataJSON,
      attestationObject: value.attestationObject,
      authenticatorData: value.authenticatorData,
      publicKey: value.publicKeyDer,
      publicKeyAlgorithm: ES256,
      transports: [...TRANSPORTS],
    }),
  );
}

export function assertionCredential(value: PageAssertion) {
  return credential(
    value.credentialId,
    {
      clientDataJSON: buffer(value.clientDataJSON),
      authenticatorData: buffer(value.authenticatorData),
      signature: buffer(value.signature),
      userHandle: buffer(value.userHandle),
    },
    () => ({
      clientDataJSON: value.clientDataJSON,
      authenticatorData: value.authenticatorData,
      signature: value.signature,
      userHandle: value.userHandle,
    }),
  );
}

export type PageCredential = ReturnType<typeof registrationCredential> | ReturnType<typeof assertionCredential>;
