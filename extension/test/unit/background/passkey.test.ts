import { describe, expect, test } from "bun:test";
import { passkeyOrigin } from "../../../src/background/passkey.ts";

const from = (origin: string, path = "/sign-in") => ({ origin, url: `${origin}${path}` });

describe("passkey origin", () => {
  test("the origin comes from the sender and defaults the rp id to its host", () => {
    expect(passkeyOrigin(from("https://login.example.co.uk"))).toEqual({
      origin: "https://login.example.co.uk",
      rpId: "login.example.co.uk",
      registrableDomain: "example.co.uk",
    });
  });

  test("a parent up to the registrable domain is accepted", () => {
    expect(passkeyOrigin(from("https://a.login.example.co.uk"), "example.co.uk")?.rpId).toBe("example.co.uk");
    expect(passkeyOrigin(from("https://alice.github.io"), "alice.github.io")?.rpId).toBe("alice.github.io");
  });

  test("a public suffix is refused as rp id", () => {
    expect(passkeyOrigin(from("https://login.example.co.uk"), "co.uk")).toBeNull();
    expect(passkeyOrigin(from("https://login.example.co.uk"), "uk")).toBeNull();
    expect(passkeyOrigin(from("https://alice.github.io"), "github.io")).toBeNull();
  });

  test("an unrelated or child domain is refused", () => {
    expect(passkeyOrigin(from("https://example.com"), "example.org")).toBeNull();
    expect(passkeyOrigin(from("https://example.com"), "evilexample.com")).toBeNull();
    expect(passkeyOrigin(from("https://evilexample.com"), "example.com")).toBeNull();
    expect(passkeyOrigin(from("https://example.com"), "login.example.com")).toBeNull();
  });

  test("ip origins are refused", () => {
    expect(passkeyOrigin(from("https://127.0.0.1"))).toBeNull();
    expect(passkeyOrigin(from("https://[::1]"))).toBeNull();
  });

  test("http is refused except on localhost", () => {
    expect(passkeyOrigin(from("http://example.com"))).toBeNull();
    expect(passkeyOrigin(from("http://localhost:8080"))?.rpId).toBe("localhost");
    expect(passkeyOrigin(from("http://app.localhost"))?.rpId).toBe("app.localhost");
    expect(passkeyOrigin(from("http://localhost.example.com"))).toBeNull();
  });

  test("a sender without a matching origin is refused", () => {
    expect(passkeyOrigin({ url: "https://example.com/" })).toBeNull();
    expect(passkeyOrigin({ origin: "null", url: "https://example.com/" })).toBeNull();
    expect(passkeyOrigin({ origin: "https://example.com", url: "https://other.com/" })).toBeNull();
    expect(passkeyOrigin({ origin: "https://example.com" })).toBeNull();
    expect(passkeyOrigin({ origin: "chrome-extension://abc", url: "chrome-extension://abc/x" })).toBeNull();
  });
});
