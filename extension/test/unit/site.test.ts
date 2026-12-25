import { describe, expect, test } from "bun:test";
import { fillsOn, parseSiteUrl, registrableDomain } from "../../src/shared/site/site.ts";
import vectors from "./test_psl.txt" with { type: "text" };

const ascii = (name: string) => (!/[^ -~]/.test(name) ? name.toLowerCase() : new URL(`http://${name}`).hostname);

describe("registrable domain", () => {
  const cases = vectors
    .split("\n")
    .map((line) => line.match(/^checkPublicSuffix\((null|'[^']*'), (null|'[^']*')\);/))
    .filter((match) => match !== null);

  test("the public suffix list's own vectors pass", () => {
    expect(cases.length).toBeGreaterThan(70);
    for (const [, input, expected] of cases) {
      if (input === "null") continue;
      const host = input.slice(1, -1);
      const want = expected === "null" ? null : ascii(expected.slice(1, -1));
      expect({ host, got: registrableDomain(host.startsWith(".") ? host : ascii(host)) }).toEqual({ host, got: want });
    }
  });

  test("private suffixes separate tenants", () => {
    expect(registrableDomain("alice.github.io")).toBe("alice.github.io");
    expect(registrableDomain("github.io")).toBeNull();
    expect(registrableDomain("127.0.0.1")).toBeNull();
  });
});

describe("fill rule", () => {
  test("the same registrable domain fills by default", () => {
    expect(fillsOn("https://mail.example.com/login", false, "https://accounts.example.com/")).toBe(true);
    expect(fillsOn("mail.example.com", false, "https://example.com/")).toBe(true);
  });

  test("exact host fills on that host only", () => {
    expect(fillsOn("https://mail.example.com", true, "https://mail.example.com/x")).toBe(true);
    expect(fillsOn("https://mail.example.com", true, "https://accounts.example.com/")).toBe(false);
  });

  test("lookalike and suffix tricks never fill", () => {
    const item = "https://bank.example.com";
    for (const page of [
      "https://bank.example.com.evil.test/",
      "https://bank-example.com/",
      "https://examplebank.com/",
      "https://xn--bnk-sna.example.org/",
      "https://bank.example.co/",
      "https://example.com@evil.test/",
    ]) {
      expect({ page, fills: fillsOn(item, false, page) }).toEqual({ page, fills: false });
    }
  });

  test("tenants of a shared hosting suffix are separate sites", () => {
    expect(fillsOn("https://alice.github.io", false, "https://mallory.github.io/")).toBe(false);
    expect(fillsOn("https://alice.github.io", false, "https://alice.github.io/repo")).toBe(true);
  });

  test("an https item never fills over http, and other schemes never fill", () => {
    expect(fillsOn("https://example.com", false, "http://example.com/")).toBe(false);
    expect(fillsOn("http://example.com", false, "https://example.com/")).toBe(true);
    expect(fillsOn("https://example.com", false, "javascript:alert(1)")).toBe(false);
    expect(fillsOn("javascript:alert(1)", false, "https://example.com/")).toBe(false);
    expect(fillsOn("data:text/html,x", false, "https://example.com/")).toBe(false);
  });

  test("ip addresses need the exact address and port", () => {
    expect(fillsOn("http://10.0.0.1", false, "http://10.0.0.1/admin")).toBe(true);
    expect(fillsOn("http://10.0.0.1", false, "http://10.0.0.1:8080/")).toBe(false);
    expect(fillsOn("http://10.0.0.1:8080", false, "http://10.0.0.1:8080/")).toBe(true);
    expect(fillsOn("http://10.0.0.1", false, "http://10.0.0.2/")).toBe(false);
  });

  test("a host without a registrable domain needs the exact host and port", () => {
    expect(fillsOn("http://nas:5000", false, "http://nas:5000/login")).toBe(true);
    expect(fillsOn("http://nas:5000", false, "http://nas:8080/")).toBe(false);
    expect(fillsOn("http://nas", false, "http://printer/")).toBe(false);
  });

  test("an exact-host item needs the same port", () => {
    expect(fillsOn("https://example.com:8443", true, "https://example.com:8443/x")).toBe(true);
    expect(fillsOn("https://example.com:8443", true, "https://example.com:9999/")).toBe(false);
    expect(fillsOn("https://example.com", true, "https://example.com:9999/")).toBe(false);
    expect(fillsOn("http://example.com", true, "https://example.com/")).toBe(true);
    expect(fillsOn("https://example.com:8443", false, "https://example.com:9999/")).toBe(true);
  });

  test("urls with credentials are refused", () => {
    expect(parseSiteUrl("https://user:pass@example.com")).toBeNull();
  });
});
