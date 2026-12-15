import { describe, expect, test } from "bun:test";
import { assertionCredential, pageAssertion, pageRegistration, registrationCredential } from "../../../src/content/passkey-credential.ts";

const registration = {
  itemId: "item",
  credentialId: "AQID",
  clientDataJSON: "e30",
  attestationObject: "oA",
  authenticatorData: "AAE",
  publicKeyDer: "MFk",
};

const assertion = { credentialId: "AQID", clientDataJSON: "e30", authenticatorData: "AAE", signature: "MEU", userHandle: "CQk" };

const bytes = (buffer: ArrayBuffer) => [...new Uint8Array(buffer)];

describe("passkey page credentials", () => {
  test("only the WebAuthn fields of a registration reach the page", () => {
    expect(pageRegistration(registration)).toEqual({
      credentialId: "AQID",
      clientDataJSON: "e30",
      attestationObject: "oA",
      authenticatorData: "AAE",
      publicKeyDer: "MFk",
    });
  });

  test("a missing, empty, padded or oversized field refuses the whole result", () => {
    for (const bad of [
      { ...registration, publicKeyDer: undefined },
      { ...registration, attestationObject: "" },
      { ...registration, clientDataJSON: "e30=" },
      { ...registration, clientDataJSON: "e3+/" },
      { ...registration, authenticatorData: 7 },
      { ...registration, attestationObject: "A".repeat(90_000) },
      [registration],
    ]) {
      expect(pageRegistration(bad)).toBeNull();
    }
    expect(pageAssertion({ ...assertion, userHandle: undefined })).toBeNull();
  });

  test("a registration becomes an attestation credential with fresh buffers", () => {
    const parsed = pageRegistration(registration);
    if (!parsed) throw new Error("expected a registration");
    const credential = registrationCredential(parsed);
    expect(credential).toMatchObject({ id: "AQID", type: "public-key", authenticatorAttachment: "platform" });
    expect(bytes(credential.rawId)).toEqual([1, 2, 3]);
    const response = credential.response as AuthenticatorAttestationResponse;
    expect(bytes(response.clientDataJSON)).toEqual([...new TextEncoder().encode("{}")]);
    expect(bytes(response.attestationObject)).toEqual([0xa0]);
    expect(bytes(response.getAuthenticatorData())).toEqual([0, 1]);
    expect(response.getAuthenticatorData()).not.toBe(response.getAuthenticatorData());
    expect(bytes(response.getPublicKey() as ArrayBuffer)).toEqual([0x30, 0x59]);
    expect(response.getPublicKeyAlgorithm()).toBe(-7);
    expect(response.getTransports()).toEqual(["internal"]);
    expect(credential.getClientExtensionResults()).toEqual({});
    expect(credential.toJSON()).toEqual({
      id: "AQID",
      rawId: "AQID",
      type: "public-key",
      authenticatorAttachment: "platform",
      response: {
        clientDataJSON: "e30",
        attestationObject: "oA",
        authenticatorData: "AAE",
        publicKey: "MFk",
        publicKeyAlgorithm: -7,
        transports: ["internal"],
      },
      clientExtensionResults: {},
    });
  });

  test("an assertion becomes an assertion credential", () => {
    const parsed = pageAssertion(assertion);
    if (!parsed) throw new Error("expected an assertion");
    const credential = assertionCredential(parsed);
    const response = credential.response as AuthenticatorAssertionResponse;
    expect(bytes(response.signature)).toEqual([0x30, 0x45]);
    expect(bytes(response.userHandle as ArrayBuffer)).toEqual([9, 9]);
    expect(credential.toJSON().response).toEqual({ clientDataJSON: "e30", authenticatorData: "AAE", signature: "MEU", userHandle: "CQk" });
  });
});
