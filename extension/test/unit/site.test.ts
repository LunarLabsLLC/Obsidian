import { describe, expect, test } from "bun:test";
import { fillsOn, parseSiteUrl, registrableDomain, siteFor } from "../../src/shared/site/site.ts";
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

describe("a login with several websites", () => {
  const three = ["https://mail.example.com/login", "http://shop.example.org:8080", "https://alice.github.io"];
  const fills = (urls: string[], page: string, exact = false) => siteFor(urls, exact, page).fills;

  test("one website follows the fill rule unchanged", () => {
    const urls = [
      "https://example.com",
      "http://example.com",
      "https://mail.example.com:8443",
      "http://10.0.0.1:8080",
      "http://nas:5000",
      "https://alice.github.io",
      "example.com",
      "",
      "not a website",
      "javascript:alert(1)",
      "https://user:pass@example.com",
    ];
    const pages = [
      ...urls.filter((url) => url.includes("://")),
      "http://mail.example.com/",
      "https://mail.example.com:9999/",
      "https://example.com.evil.test/",
      "https://10.0.0.1:8080/",
      "http://nas/",
      "https://mallory.github.io/",
      "about:blank",
      "",
    ];
    for (const url of urls)
      for (const page of pages)
        for (const exact of [false, true])
          expect({ url, page, exact, fills: fills([url], page, exact) }).toEqual({ url, page, exact, fills: fillsOn(url, exact, page) });
  });

  test("each website and its subdomains fill, in any order", () => {
    for (const urls of [three, [...three].reverse()]) {
      expect(siteFor(urls, false, "https://mail.example.com/")).toEqual({ url: three[0], fills: true });
      expect(siteFor(urls, false, "http://pay.shop.example.org/")).toEqual({ url: three[1], fills: true });
      expect(siteFor(urls, false, "https://alice.github.io/repo")).toEqual({ url: three[2], fills: true });
    }
  });

  test("a lookalike of any website never fills", () => {
    for (const page of [
      "https://mail.example.com.evil.test/",
      "https://shop-example.org/",
      "https://example.co/",
      "https://mallory.github.io/",
      "https://github.io/",
      "https://example.org@evil.test/",
    ])
      expect({ page, fills: fills(three, page) }).toEqual({ page, fills: false });
  });

  test("an http website never opens an https website of the same login to http", () => {
    expect(fills(three, "http://mail.example.com/login")).toBe(false);
    expect(fills(["https://accounts.example.com", "http://old.example.com"], "http://accounts.example.com/")).toBe(false);
    expect(fills(["https://accounts.example.com", "http://old.example.com"], "http://wifi.example.com/")).toBe(false);
    expect(fills(["https://accounts.example.com", "http://old.example.com"], "http://old.example.com/")).toBe(true);
    expect(fills(["https://accounts.example.com", "http://old.example.com"], "https://wifi.example.com/")).toBe(true);
    expect(siteFor(["http://old.example.com", "https://accounts.example.com"], false, "http://wifi.example.com/")).toEqual({
      url: "https://accounts.example.com",
      fills: false,
    });
  });

  test("an https and an http website on one host: https wins in both orders", () => {
    for (const [secure, open, page] of [
      ["https://example.com", "http://example.com", "http://example.com/login"],
      ["https://example.com:8443", "http://example.com:8080", "http://example.com:8080/"],
      ["https://10.0.0.1:5001", "http://10.0.0.1:5000", "http://10.0.0.1:5000/"],
      ["https://nas:5001", "http://nas:5000", "http://nas:5000/"],
    ] as const)
      for (const urls of [
        [secure, open],
        [open, secure],
      ])
        for (const exact of [false, true]) {
          expect({ urls, exact, ...siteFor(urls, exact, page) }).toEqual({ urls, exact, url: secure, fills: false });
          expect({ urls, exact, fills: fills(urls, secure, exact) }).toEqual({ urls, exact, fills: true });
        }
    for (const urls of [
      ["https://accounts.example.com", "http://old.example.com"],
      ["http://old.example.com", "https://accounts.example.com"],
    ])
      expect(siteFor(urls, false, "http://old.example.com/")).toEqual({ url: "http://old.example.com", fills: true });
  });

  test("the exact address setting and ports hold for each website", () => {
    const urls = ["https://example.com:8443", "https://mail.example.org", "http://10.0.0.1:8080"];
    expect(fills(urls, "https://example.com:8443/", true)).toBe(true);
    expect(fills(urls, "https://example.com/", true)).toBe(false);
    expect(fills(urls, "https://mail.example.org/", true)).toBe(true);
    expect(fills(urls, "https://mail.example.org:8443/", true)).toBe(false);
    expect(fills(urls, "https://example.org/", true)).toBe(false);
    expect(fills(urls, "http://10.0.0.1:8080/")).toBe(true);
    expect(fills(urls, "http://10.0.0.1:8443/")).toBe(false);
  });

  test("an empty or invalid website is skipped", () => {
    const urls = ["", "not a website", "https://user:pass@example.net", "https://example.com"];
    expect(siteFor(urls, false, "https://example.com/")).toEqual({ url: "https://example.com", fills: true });
    expect(siteFor(urls, false, null)).toEqual({ url: "https://example.com", fills: false });
    expect(fills(urls, "https://example.net/")).toBe(false);
    expect(siteFor(["not a website"], false, "https://example.com/")).toEqual({ url: "not a website", fills: false });
    expect(siteFor([], false, "https://example.com/")).toEqual({ url: null, fills: false });
  });

  test("off its websites the login shows the first one, or the one nearest to the page", () => {
    expect(siteFor(three, false, "https://other.test/").url).toBe(three[0]);
    expect(siteFor(three, true, "https://pay.shop.example.org/")).toEqual({ url: three[1], fills: false });
    const pair = ["http://example.com", "https://mail.example.com"];
    expect(siteFor(pair, false, "https://mail.example.com/")).toEqual({ url: pair[1], fills: true });
    expect(siteFor(pair, true, "http://pay.example.com/")).toEqual({ url: pair[0], fills: false });
  });
});
