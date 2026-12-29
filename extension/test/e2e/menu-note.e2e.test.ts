import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, pickFills, scratch, type Tab, until, vaultAdded } from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const NOTE = "Obsidian is not showing its menu because this page could hide or alter it.";

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const loginForm = `<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>
<div style="height:2400px"></div>`;

const cookies = `<div id="cookies" popover="manual" style="inset:auto 16px 16px auto;width:220px;margin:0;padding:12px;border:1px solid #888">We use cookies.</div>`;
const cookieNotice = `${cookies}<script>document.getElementById("cookies").showPopover();</script>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/login") return doc(`<h1>Sign in</h1>${loginForm}`);
    if (url.pathname === "/later") return doc(`<h1>Sign in</h1>${loginForm}${cookies}`);
    if (url.pathname === "/cookies") return doc(`<h1>Sign in</h1>${loginForm}${cookieNotice}`);
    if (url.pathname === "/low") return doc(`<h1>Sign in</h1><div style="height:1600px"></div>${loginForm}${cookieNotice}`);
    return new Response("not found", { status: 404 });
  },
});
const at = (path: string) => `http://bank.example:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

const values = (tab: Frame) =>
  tab.evaluate<{ u: string; p: string }>(`({ u: document.getElementById("u").value, p: document.getElementById("p").value })`);
const count = (tab: Frame, tag: string) => tab.evaluate<number>(`document.querySelectorAll(${JSON.stringify(tag)}).length`);
const focused = (tab: Frame) => tab.evaluate<string>("document.activeElement.localName");
const settling = (menu: Frame) => menu.evaluate<boolean>(`document.getElementById("menu").hasAttribute("data-settling")`);
const holdWait = (menu: Frame) =>
  menu.evaluate(`(() => {
    const now = performance.now();
    performance.now = () => now;
    globalThis.heldPresses = 0;
    document.querySelector("li").addEventListener("click", (event) => { if (event.isTrusted) globalThis.heldPresses++; });
  })()`);
const releaseWait = (menu: Frame) => menu.evaluate("delete performance.now");
const field = (tab: Frame) =>
  tab.evaluate<{ x: number; y: number; top: number; right: number; bottom: number; left: number }>(
    `(() => { const r = document.getElementById("u").getBoundingClientRect(); return { x: r.x + 4, y: r.y + r.height / 2, top: r.top, right: r.right, bottom: r.bottom, left: r.left }; })()`,
  );

for (const name of browsers) {
  describe(`menu note (${name})`, () => {
    let driver: Driver;

    async function pressMarker(page: Tab): Promise<void> {
      const r = await field(page);
      await page.mouseClick(r.x, r.y);
      expect(
        await until(
          () => count(page, "obsidian-marker"),
          (n) => n > 0,
        ),
      ).toBe(1);
      await page.mouseClick(r.right - 20, r.y);
    }

    async function rowPoint(page: Tab, menu: Frame): Promise<{ x: number; y: number }> {
      const r = await field(page);
      const row = await menu.evaluate<{ x: number; y: number; w: number; h: number }>(
        `(() => { const b = document.querySelector(".row").getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height }; })()`,
      );
      const left = await page.evaluate<number>(`Math.max(8, Math.min(${r.left}, innerWidth - 328))`);
      return { x: left + row.x + row.w / 2, y: r.bottom + 4 + row.y + row.h / 2 };
    }

    beforeAll(async () => {
      const dir = scratch(`menu-note-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await vaultAdded(setup);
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

    test("#141: after a scroll the rows wait again, a press then fills nothing, and a later press fills", async () => {
      const page = await driver.open(at("/login"));
      await pressMarker(page);
      const menu = await page.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      expect(
        await until(
          () => settling(menu),
          (waiting) => !waiting,
        ),
      ).toBe(false);
      await holdWait(menu);
      await page.evaluate("scrollBy(0, 40)");
      expect(
        await until(
          () => settling(menu),
          (waiting) => waiting,
        ),
      ).toBe(true);
      const point = await rowPoint(page, menu);
      await page.mouseClick(point.x, point.y);
      const presses = await until(
        () => menu.evaluate<number>("heldPresses").catch(() => -1),
        (seen) => seen !== 0,
      );
      await sleep(300);
      expect(await values(page)).toEqual({ u: "", p: "" });
      expect(await focused(page)).not.toBe("body");
      expect(await count(page, "obsidian-menu")).toBe(1);
      expect(presses).toBe(1);
      expect(await settling(menu)).toBe(true);
      await releaseWait(menu);
      expect(
        await until(
          () => settling(menu),
          (waiting) => !waiting,
        ),
      ).toBe(false);
      expect(await menu.evaluate<string>("document.activeElement.className")).toContain("row");
      await pickFills(page, menu, ".row", async () => (await values(page)).p !== "");
      expect(await values(page)).toEqual({ u: BANK.username, p: BANK.password });
      expect(await page.evaluate<string>("document.activeElement.id")).toBe("u");
      await page.close();
    }, 60000);

    test("#141: a pick made as the page opens a popover fills nothing, shows the note and gives focus back to the field", async () => {
      const page = await driver.open(at("/later"));
      await pressMarker(page);
      const menu = await page.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      expect(
        await until(
          () => settling(menu),
          (waiting) => !waiting,
        ),
      ).toBe(false);
      await menu.evaluate(`setTimeout(() => document.querySelector(".row").click(), 150)`);
      await page.evaluate(
        `(() => { const end = performance.now() + 500; document.getElementById("cookies").showPopover(); while (performance.now() < end); })()`,
      );
      await sleep(500);
      expect(await values(page)).toEqual({ u: "", p: "" });
      expect(await count(page, "obsidian-menu")).toBe(0);
      expect(await page.evaluate<string>("document.activeElement.id")).toBe("u");
      if (name === "chromium") expect((await page.shadowRect("obsidian-marker", "p"))?.text).toContain(NOTE);
      await page.close();
    }, 60000);

    test("#141: Escape on the marker takes the refusal note away and leaves the marker focused", async () => {
      const page = await driver.open(at("/cookies"));
      await pressMarker(page);
      await sleep(600);
      expect(await count(page, "obsidian-menu")).toBe(0);
      expect(await page.evaluate<string>("document.activeElement.id")).toBe("u");
      if (name === "chromium") expect((await page.shadowRect("obsidian-marker", "p"))?.text).toContain(NOTE);
      await page.press("Tab");
      expect(await focused(page)).toBe("obsidian-marker");
      if (name === "chromium") expect(await page.shadowRect("obsidian-marker", "p")).not.toBeNull();
      await page.press("Escape");
      await sleep(200);
      expect(await focused(page)).toBe("obsidian-marker");
      if (name === "chromium") expect(await page.shadowRect("obsidian-marker", "p")).toBeNull();
      await page.close();
    }, 60000);

    if (name === "chromium") {
      test("#141: the refusal note follows its field on a scroll and goes above a field at the bottom edge", async () => {
        const page = await driver.open(at("/cookies"));
        await pressMarker(page);
        const shown = await until(
          () => page.shadowRect("obsidian-marker", "p"),
          (note) => note !== null,
        );
        const before = await field(page);
        expect(shown?.top).toBe(before.bottom + 4);
        await page.evaluate("scrollBy(0, 120)");
        const after = await field(page);
        expect(after.bottom).toBe(before.bottom - 120);
        const followed = await until(
          () => page.shadowRect("obsidian-marker", "p"),
          (note) => note?.top === after.bottom + 4,
          2000,
        );
        expect(followed?.top).toBe(after.bottom + 4);
        expect(followed?.left).toBe(after.left);
        await page.close();
        const low = await driver.open(at("/low"));
        await low.evaluate(`scrollBy(0, document.getElementById("u").getBoundingClientRect().bottom - innerHeight + 6)`);
        await pressMarker(low);
        const edge = await field(low);
        const above = await until(
          () => low.shadowRect("obsidian-marker", "p"),
          (note) => note !== null,
        );
        expect(edge.bottom).toBeGreaterThan((await low.evaluate<number>("innerHeight")) - 8);
        expect(above?.bottom).toBe(edge.top - 4);
        await low.close();
      }, 60000);
    }
  });
}
