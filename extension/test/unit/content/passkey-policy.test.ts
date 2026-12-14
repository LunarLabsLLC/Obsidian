import { describe, expect, test } from "bun:test";
import { classifyCreateOptions, classifyGetOptions, type PasskeyFrame, passkeyPolicyDenial } from "../../../src/content/passkey-policy.ts";

const ORIGIN = "https://example.com";

function policy(allowed: string[], known = ["publickey-credentials-create", "publickey-credentials-get"]) {
  return { allowsFeature: (feature: string) => allowed.includes(feature), features: () => known };
}

function topFrame(overrides: Partial<Record<keyof PasskeyFrame, unknown>> = {}): PasskeyFrame {
  const frame: Record<string, unknown> = { isSecureContext: true, origin: ORIGIN, ...overrides };
  frame.top = frame;
  frame.parent = frame;
  return frame as PasskeyFrame;
}

function crossOriginFrame(overrides: Partial<Record<keyof PasskeyFrame, unknown>> = {}): PasskeyFrame {
  const top = {
    get origin(): string {
      throw new DOMException("Blocked a frame from accessing a cross-origin frame.", "SecurityError");
    },
  };
  return { isSecureContext: true, origin: ORIGIN, top, parent: top, ...overrides } as PasskeyFrame;
}

function sameOriginFrame(overrides: Partial<Record<keyof PasskeyFrame, unknown>> = {}): PasskeyFrame {
  const top: Record<string, unknown> = { origin: ORIGIN };
  top.top = top;
  top.parent = top;
  return { isSecureContext: true, origin: ORIGIN, top, parent: top, ...overrides } as PasskeyFrame;
}

const challenge = new Uint8Array([1, 2, 3, 4]);

function createOptions(publicKey: Record<string, unknown> = {}) {
  return {
    publicKey: {
      challenge,
      rp: { name: "Example", id: "example.com" },
      user: { id: new Uint8Array([9, 9]), name: "ada", displayName: "Ada" },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      ...publicKey,
    },
  };
}

describe("passkey permissions policy", () => {
  test("a top-level frame whose policy allows both features may use either API", () => {
    const frame = topFrame({ document: { permissionsPolicy: policy(["publickey-credentials-create", "publickey-credentials-get"]) } });
    expect(passkeyPolicyDenial("create", frame)).toBeNull();
    expect(passkeyPolicyDenial("get", frame)).toBeNull();
  });

  test("a policy that disallows a feature denies only that API", () => {
    const frame = topFrame({ document: { permissionsPolicy: policy(["publickey-credentials-get"]) } });
    expect(passkeyPolicyDenial("create", frame)).toBe("policy-denied");
    expect(passkeyPolicyDenial("get", frame)).toBeNull();
    const getDenied = topFrame({ document: { permissionsPolicy: policy(["publickey-credentials-create"]) } });
    expect(passkeyPolicyDenial("get", getDenied)).toBe("policy-denied");
  });

  test("the legacy featurePolicy is used when permissionsPolicy is missing", () => {
    const frame = topFrame({ document: { featurePolicy: policy([]) } });
    expect(passkeyPolicyDenial("get", frame)).toBe("policy-denied");
  });

  test("a feature the browser does not list counts as an absent policy API", () => {
    const frame = topFrame({ document: { permissionsPolicy: policy([], []) } });
    expect(passkeyPolicyDenial("create", frame)).toBeNull();
    const iframe = crossOriginFrame({ document: { permissionsPolicy: policy([], []) } });
    expect(passkeyPolicyDenial("get", iframe)).toBe("policy-unavailable");
  });

  test("without a policy API a top-level or same-origin frame is allowed and a cross-origin frame is not", () => {
    expect(passkeyPolicyDenial("create", topFrame({ document: {} }))).toBeNull();
    expect(passkeyPolicyDenial("get", topFrame())).toBeNull();
    expect(passkeyPolicyDenial("get", sameOriginFrame())).toBeNull();
    expect(passkeyPolicyDenial("get", crossOriginFrame())).toBe("policy-unavailable");
    expect(passkeyPolicyDenial("create", crossOriginFrame({ navigator: { userActivation: { isActive: true } } }))).toBe(
      "policy-unavailable",
    );
  });

  test("an insecure context or opaque origin is denied", () => {
    expect(passkeyPolicyDenial("get", topFrame({ isSecureContext: false }))).toBe("insecure-context");
    expect(passkeyPolicyDenial("create", topFrame({ isSecureContext: undefined }))).toBe("insecure-context");
    expect(passkeyPolicyDenial("get", topFrame({ origin: "null" }))).toBe("opaque-origin");
  });

  test("creation in a cross-origin iframe needs user activation and an allowing policy", () => {
    const document = { permissionsPolicy: policy(["publickey-credentials-create", "publickey-credentials-get"]) };
    expect(passkeyPolicyDenial("create", crossOriginFrame({ document }))).toBe("user-activation-required");
    expect(passkeyPolicyDenial("create", crossOriginFrame({ document, navigator: { userActivation: { isActive: false } } }))).toBe(
      "user-activation-required",
    );
    expect(passkeyPolicyDenial("create", crossOriginFrame({ document, navigator: { userActivation: { isActive: true } } }))).toBeNull();
    expect(passkeyPolicyDenial("get", crossOriginFrame({ document }))).toBeNull();
    expect(passkeyPolicyDenial("get", crossOriginFrame({ document: { permissionsPolicy: policy([]) } }))).toBe("policy-denied");
  });

  test("a throwing policy API denies", () => {
    const throwing = {
      allowsFeature: () => {
        throw new Error("boom");
      },
    };
    expect(passkeyPolicyDenial("get", topFrame({ document: { permissionsPolicy: throwing } }))).toBe("policy-denied");
  });
});

describe("passkey option classification", () => {
  test("requests without publicKey, or with conditional mediation, pass through", () => {
    expect(classifyCreateOptions(undefined).kind).toBe("passthrough");
    expect(classifyCreateOptions({ password: {} }).kind).toBe("passthrough");
    expect(classifyGetOptions({ mediation: "conditional", publicKey: { challenge } }).kind).toBe("passthrough");
  });

  test("unsupported attachments and algorithms pass through", () => {
    expect(classifyCreateOptions(createOptions({ authenticatorSelection: { authenticatorAttachment: "cross-platform" } })).kind).toBe(
      "passthrough",
    );
    expect(classifyCreateOptions(createOptions({ pubKeyCredParams: [{ type: "public-key", alg: -257 }] })).kind).toBe("passthrough");
  });

  test("malformed publicKey options are rejected before forwarding", () => {
    expect(classifyCreateOptions({ publicKey: "nope" }).kind).toBe("invalid");
    expect(classifyCreateOptions(createOptions({ challenge: "not-a-buffer" })).kind).toBe("invalid");
    expect(classifyCreateOptions(createOptions({ user: { id: new Uint8Array(65), name: "ada", displayName: "Ada" } })).kind).toBe(
      "invalid",
    );
    expect(classifyCreateOptions(createOptions({ rp: { name: "Example", id: "exa mple.com" } })).kind).toBe("invalid");
    expect(classifyCreateOptions(createOptions({ pubKeyCredParams: [{ type: "public-key", alg: "ES256" }] })).kind).toBe("invalid");
    expect(classifyCreateOptions(createOptions({ timeout: -1 })).kind).toBe("invalid");
    expect(classifyGetOptions({ publicKey: { challenge, allowCredentials: [{ type: "public-key", id: "x" }] } }).kind).toBe("invalid");
    expect(classifyGetOptions({ publicKey: { challenge: new Uint8Array(0) } }).kind).toBe("invalid");
  });

  test("valid creation options become a base64url wire request", () => {
    const result = classifyCreateOptions(
      createOptions({
        timeout: 60000,
        excludeCredentials: [{ type: "public-key", id: new Uint8Array([255, 254]) }],
        authenticatorSelection: { userVerification: "required" },
      }),
    );
    expect(result).toEqual({
      kind: "valid",
      timeoutMs: 60000,
      request: {
        challenge: "AQIDBA",
        userHandle: "CQk",
        username: "ada",
        algorithms: [-7],
        exclude: ["__4"],
        verificationRequired: true,
        rpId: "example.com",
      },
    });
  });

  test("valid request options become a base64url wire request", () => {
    expect(
      classifyGetOptions({ publicKey: { challenge: challenge.buffer, allowCredentials: [{ type: "public-key", id: challenge }] } }),
    ).toEqual({
      kind: "valid",
      request: { challenge: "AQIDBA", allowCredentials: ["AQIDBA"], verificationRequired: false },
    });
  });
});
