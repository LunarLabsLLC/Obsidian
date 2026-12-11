import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const NOTE = "Obsidian is not showing its menu because this page could hide or alter it.";

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}dialog{border:1px solid #888;padding:24px}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const loginForm = `<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>`;

const page = (dialogStyle: string, extra = "") =>
  doc(
    `<h1>Sign in to the bank</h1><button id="open" type="button">Sign in</button>
<dialog id="sheet" style="${dialogStyle}"><h2>Sign in</h2>${loginForm}</dialog>${extra}
<script>document.getElementById("sheet").showModal();</script>`,
  );

const popover = `<div id="cookies" popover="manual" style="inset:0;width:100vw;height:100vh;margin:0;border:0;padding:40px;background:#fff;pointer-events:none;box-sizing:border-box"><h1>Cookie settings</h1></div>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/plain") return page("");
    if (url.pathname === "/moved") return page("transform:translate(60px,40px);overflow:hidden");
    if (url.pathname === "/popover") return page("", popover);
    if (url.pathname === "/second")
      return page("", `<dialog id="other"><p>Terms</p></dialog><script>document.getElementById("other").showModal();</script>`);
    if (url.pathname === "/nested")
      return doc(
        `<dialog id="outer"><p>Account</p><dialog id="sheet"><h2>Sign in</h2>${loginForm}</dialog></dialog>
<script>document.getElementById("outer").showModal(); document.getElementById("sheet").showModal();</script>`,
      );
    return new Response("not found", { status: 404 });
  },
});
const at = (path: string) => `http://bank.example:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

async function until<T>(read: () => Promise<T>, ok: (value: T) => boolean, timeout = 10000): Promise<T> {
  const deadline = Date.now() + timeout;
  let value = await read();
  while (!ok(value) && Date.now() < deadline) {
    await sleep(50);
    value = await read();
  }
  return value;
}

const values = (tab: Frame) =>
  tab.evaluate<{ u: string; p: string }>(`({ u: document.getElementById("u").value, p: document.getElementById("p").value })`);
const count = (tab: Frame, tag: string) => tab.evaluate<number>(`document.querySelectorAll(${JSON.stringify(tag)}).length`);
const settling = (menu: Frame) => menu.evaluate<boolean>(`document.getElementById("menu").hasAttribute("data-settling")`);
const open = (tab: Frame) => tab.evaluate<boolean>(`document.getElementById("sheet").open`);
const field = (tab: Frame) =>
  tab.evaluate<{ x: number; y: number; top: number; right: number; bottom: number; left: number }>(
    `(() => { const r = document.getElementById("u").getBoundingClientRect(); return { x: r.x + 4, y: r.y + r.height / 2, top: r.top, right: r.right, bottom: r.bottom, left: r.left }; })()`,
  );

for (const name of browsers) {
  describe(`menu inside a modal dialog (${name})`, () => {
    let driver: Driver;

    async function openMenu(tab: Tab): Promise<Frame> {
      const spot = await field(tab);
      await tab.mouseClick(spot.x, spot.y);
      expect(
        await until(
          () => count(tab, "obsidian-marker"),
          (markers) => markers > 0,
        ),
      ).toBe(1);
      await tab.press("ArrowDown");
      const menu = await tab.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      expect(
        await until(
          () => settling(menu),
          (waiting) => !waiting,
        ),
      ).toBe(false);
      return menu;
    }

    async function pickByMouse(tab: Tab, menu: Frame): Promise<void> {
      const spot = await field(tab);
      const row = await menu.evaluate<{ x: number; y: number; w: number; h: number }>(
        `(() => { const b = document.querySelector(".row").getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height }; })()`,
      );
      const left = await tab.evaluate<number>(`Math.max(8, Math.min(${spot.left}, innerWidth - 328))`);
      await tab.mouseClick(left + row.x + row.w / 2, spot.bottom + 4 + row.y + row.h / 2);
    }

    beforeAll(async () => {
      const dir = scratch(`menu-dialog-${name}`);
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

    for (const [how, path] of [
      ["a modal dialog", "/plain"],
      ["the topmost of two nested modal dialogs", "/nested"],
    ] as [string, string][]) {
      test(`#131: the menu opens for a field inside ${how}, and a press on a row fills`, async () => {
        const tab = await driver.open(at(path));
        await tab.waitForSelector("#u");
        const menu = await openMenu(tab);
        await pickByMouse(tab, menu);
        expect(
          await until(
            () => values(tab),
            (value) => value.p !== "",
          ),
        ).toEqual({ u: BANK.username, p: BANK.password });
        expect(await open(tab)).toBe(true);
        expect(await tab.evaluate<string>("document.activeElement.id")).toBe("u");
        await tab.close();
      }, 60000);
    }

    test("#131: Escape closes the menu and leaves the dialog open, and the next Escape is the page's", async () => {
      const tab = await driver.open(at("/plain"));
      await tab.waitForSelector("#u");
      await openMenu(tab);
      await tab.press("Escape");
      expect(
        await until(
          () => count(tab, "obsidian-menu"),
          (menus) => menus === 0,
        ),
      ).toBe(0);
      expect(await open(tab)).toBe(true);
      expect(await tab.evaluate<string>("document.activeElement.id")).toBe("u");
      await tab.press("Escape");
      expect(
        await until(
          () => open(tab),
          (still) => !still,
        ),
      ).toBe(false);
      await tab.close();
    }, 60000);

    test("#131: Escape with the menu focused closes the menu alone", async () => {
      const tab = await driver.open(at("/plain"));
      await tab.waitForSelector("#u");
      const menu = await openMenu(tab);
      await menu.evaluate(`document.querySelector(".row").focus()`);
      await tab.press("Escape");
      expect(
        await until(
          () => count(tab, "obsidian-menu"),
          (menus) => menus === 0,
        ),
      ).toBe(0);
      expect(await open(tab)).toBe(true);
      await tab.close();
    }, 60000);

    test("#131: the page closing the dialog takes the menu with it", async () => {
      const tab = await driver.open(at("/plain"));
      await tab.waitForSelector("#u");
      await openMenu(tab);
      await tab.evaluate(`document.getElementById("sheet").close()`);
      expect(
        await until(
          () => count(tab, "obsidian-menu"),
          (menus) => menus === 0,
        ),
      ).toBe(0);
      expect(await tab.evaluate<number>(`document.querySelector("obsidian-marker").getClientRects().length`)).toBe(0);
      await tab.close();
    }, 60000);

    test("#131: a popover the page opens over the menu closes it, and a press then fills nothing", async () => {
      const tab = await driver.open(at("/popover"));
      await tab.waitForSelector("#u");
      const menu = await openMenu(tab);
      await menu.evaluate(`setTimeout(() => document.querySelector(".row").click(), 150)`);
      await tab.evaluate(
        `(() => { const end = performance.now() + 500; document.getElementById("cookies").showPopover(); while (performance.now() < end); })()`,
      );
      await sleep(600);
      expect(await values(tab)).toEqual({ u: "", p: "" });
      expect(await count(tab, "obsidian-menu")).toBe(0);
      await tab.close();
    }, 60000);

    test("#131: a transform the page puts on the dialog refuses the menu", async () => {
      const tab = await driver.open(at("/moved"));
      await tab.waitForSelector("#u");
      const spot = await field(tab);
      await tab.mouseClick(spot.x, spot.y);
      await tab.press("ArrowDown");
      await sleep(800);
      expect(await count(tab, "obsidian-menu")).toBe(0);
      if (name === "chromium") expect((await tab.shadowRect("obsidian-marker", "p"))?.text).toContain(NOTE);
      await tab.close();
    }, 60000);

    test("#131: a second modal dialog that does not hold the field refuses the menu", async () => {
      const tab = await driver.open(at("/second"));
      await tab.waitForSelector("#u");
      const spot = await field(tab);
      await tab.mouseClick(spot.x, spot.y);
      await tab.press("ArrowDown");
      await sleep(800);
      expect(await count(tab, "obsidian-menu")).toBe(0);
      if (name === "chromium") expect((await tab.shadowRect("obsidian-marker", "p"))?.text).toContain(NOTE);
      await tab.close();
    }, 60000);
  });
}
