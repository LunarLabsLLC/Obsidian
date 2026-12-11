import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}iframe{display:block;width:420px;height:260px;border:1px solid #888}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const loginForm = `<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    const src = url.searchParams.get("src") ?? "/login";
    if (["/login", "/other", "/inner"].includes(url.pathname)) return doc(`<h1>Sign in</h1>${loginForm}`);
    if (url.pathname === "/frame") return doc(`<h1>Embedded sign-in</h1><iframe id="child" src="${src}"></iframe>`);
    if (url.pathname === "/two")
      return doc(`<h1>Two sign-ins</h1><iframe id="child" src="/login"></iframe><iframe id="second" src="/login"></iframe>`);
    if (url.pathname === "/both") return doc(`<h1>Sign in</h1>${loginForm}<iframe id="child" src="/login"></iframe>`);
    return new Response("not found", { status: 404 });
  },
});
const at = (host: string, path: string) => `http://${host}:${server.port}${path}`;
const embeds = (host: string, inner: string) => at(host, `/frame?src=${encodeURIComponent(inner)}`);

afterAll(() => {
  server.stop(true);
});

async function until<T>(read: () => Promise<T>, ok: (value: T) => boolean, timeout = 10000): Promise<T> {
  const deadline = Date.now() + timeout;
  let value = await read();
  while (!ok(value) && Date.now() < deadline) {
    await sleep(100);
    value = await read();
  }
  return value;
}

const values = (frame: Frame) =>
  frame.evaluate<{ u: string; p: string }>(`({ u: document.getElementById("u").value, p: document.getElementById("p").value })`);

for (const name of browsers) {
  describe(`fill inside a frame (${name})`, () => {
    let driver: Driver;

    async function pick(page: Tab): Promise<boolean> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await page.front();
      const filled = await popup.evaluate<boolean>(
        `(async () => { const list = await chrome.runtime.sendMessage({ kind: "popup:list", query: "", vault: null }); const item = list.items.find((entry) => entry.title === ${JSON.stringify(BANK.title)}); return chrome.runtime.sendMessage({ kind: "popup:fill", vault: item.vault, id: item.id }); })()`,
      );
      await popup.close();
      return filled;
    }

    async function child(page: Tab, part = `/login`): Promise<Frame> {
      const frame = await page.frame(part);
      await frame.waitForSelector("#p");
      await sleep(800);
      return frame;
    }

    beforeAll(async () => {
      const dir = scratch(`frame-fill-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await setup.waitForSelector(".status--success");
      await setup.close();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      await popup.close();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("#355: a pick fills the sign-in form inside a frame of the tab's own origin", async () => {
      const page = await driver.open(at("bank.example", "/frame"));
      const frame = await child(page);
      expect(
        await until(
          () => pick(page),
          (filled) => filled,
        ),
      ).toBe(true);
      expect(
        await until(
          () => values(frame),
          (value) => value.p !== "",
        ),
      ).toEqual({ u: BANK.username, p: BANK.password });
      await page.close();
    }, 60000);

    test("#355: a pick never fills a frame of another origin, same site or not", async () => {
      for (const inner of [at("login.bank.example", "/other"), at("evil.test", "/other")]) {
        const page = await driver.open(embeds("bank.example", inner));
        const frame = await child(page, "/other");
        expect(await pick(page)).toBe(false);
        await sleep(500);
        expect(await values(frame)).toEqual({ u: "", p: "" });
        await page.close();
      }
    }, 60000);

    test("#355: a pick never fills a frame of the tab's origin nested in a frame of another origin", async () => {
      const page = await driver.open(embeds("bank.example", embeds("login.bank.example", at("bank.example", "/inner"))));
      const frame = await child(page, "/inner");
      expect(await pick(page)).toBe(false);
      await sleep(500);
      expect(await values(frame)).toEqual({ u: "", p: "" });
      await page.close();
    }, 60000);

    test("#355: two candidate frames fill nothing", async () => {
      const page = await driver.open(at("bank.example", "/two"));
      await page.waitForSelector("#second");
      const frames = page.frames().filter((frame) => frame.url().includes("/login"));
      expect(frames.length).toBe(2);
      expect(await pick(page)).toBe(false);
      await sleep(500);
      for (const frame of frames) expect(await values(frame)).toEqual({ u: "", p: "" });
      await page.close();
    }, 60000);

    test("#355: a password field in the top document keeps the fill there", async () => {
      const page = await driver.open(at("bank.example", "/both"));
      const frame = await child(page);
      expect(await pick(page)).toBe(true);
      expect(
        await until(
          () => values(page),
          (value) => value.p !== "",
        ),
      ).toEqual({ u: BANK.username, p: BANK.password });
      await sleep(500);
      expect(await values(frame)).toEqual({ u: "", p: "" });
      await page.close();
    }, 60000);

    test("#355: a login field inside a frame of the tab's origin gets the marker and the note, never the menu", async () => {
      const page = await driver.open(at("bank.example", "/frame"));
      const frame = await child(page);
      await frame.click("#p");
      expect(
        await until(
          () => frame.evaluate<number>("document.querySelectorAll('obsidian-marker').length"),
          (count) => count > 0,
        ),
      ).toBe(1);
      await page.press("ArrowDown");
      await sleep(600);
      expect(await frame.evaluate<number>("document.querySelectorAll('obsidian-menu').length")).toBe(0);
      expect(await page.evaluate<number>("document.querySelectorAll('obsidian-menu').length")).toBe(0);
      await page.close();
    }, 60000);

    test("#355: a login field inside a frame of another origin still gets no marker", async () => {
      const page = await driver.open(embeds("bank.example", at("login.bank.example", "/other")));
      const frame = await child(page, "/other");
      await frame.click("#p");
      await sleep(800);
      expect(await frame.evaluate<number>("document.querySelectorAll('obsidian-marker, obsidian-menu').length")).toBe(0);
      await page.close();
    }, 60000);
  });
}
