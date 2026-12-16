import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  chromiumDriver,
  type Driver,
  type Frame,
  firefoxDriver,
  pickFills,
  scratch,
  storedPreference,
  type Tab,
  until,
  vaultAdded,
} from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const recorder = `<script>
window.messages = [];
addEventListener("message", (event) => { if (event.source !== window) messages.push(event.data); });
</script>`;

const loginForm = `<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>`;

const probeForm = `<form id="f" style="position:absolute;left:-10000px;top:0" action="/nowhere"><input id="pu" type="email"><input id="pp" type="password"></form>
<button id="continue" type="button">Continue</button>
<script>
document.getElementById("f").addEventListener("submit", (e) => e.preventDefault());
const promptShown = () => document.querySelectorAll("obsidian-prompt").length > 0;
window.probe = async (u, p) => {
  document.getElementById("pu").value = u;
  document.getElementById("pp").value = p;
  const f = document.getElementById("f");
  f.dispatchEvent(new Event("submit", { cancelable: true }));
  f.requestSubmit();
  await new Promise((r) => setTimeout(r, 1200));
  return promptShown();
};
document.getElementById("continue").addEventListener("click", () => {
  document.getElementById("pu").value = "planted@evil.test";
  document.getElementById("pp").value = "attacker-chosen-pw";
});
</script>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/probe") return doc(`${recorder}<h1>Any page script</h1>${probeForm}`);
    if (url.pathname === "/login") return doc(`${recorder}<h1>Sign in</h1>${loginForm}`);
    if (url.pathname === "/clickjack")
      return doc(`${recorder}<h1>Win a prize</h1>${loginForm}
<div id="decoy" popover="manual" style="inset:0;width:100vw;height:100vh;margin:0;border:0;padding:40px;background:#fff;pointer-events:none;box-sizing:border-box">
<h1>Cookie settings</h1><p>Click Accept twice to continue.</p></div>
<script>
document.getElementById("u").focus();
document.getElementById("decoy").showPopover();
</script>`);
    return new Response("not found", { status: 404 });
  },
});
const at = (host: string, path: string) => `http://${host}:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

const values = (tab: Frame) =>
  tab.evaluate<{ u: string; p: string }>(`({ u: document.getElementById("u").value, p: document.getElementById("p").value })`);
const count = (tab: Frame, tag: string) => tab.evaluate<number>(`document.querySelectorAll(${JSON.stringify(tag)}).length`);
const field = (tab: Frame) =>
  tab.evaluate<{ x: number; y: number; right: number; bottom: number; left: number }>(
    `(() => { const r = document.getElementById("u").getBoundingClientRect(); return { x: r.x + 4, y: r.y + r.height / 2, right: r.right, bottom: r.bottom, left: r.left }; })()`,
  );

for (const name of browsers) {
  describe(`extension boundary (${name})`, () => {
    let driver: Driver;
    let dir: string;
    const launch = () => (name === "firefox" ? firefoxDriver(dir, join(dist, "firefox")) : chromiumDriver(dir, join(dist, "chromium")));

    async function unlock(page: Tab): Promise<void> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await page.front();
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      await popup.close();
    }

    async function vaultText(): Promise<string> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row", 20000);
      const text = await popup.evaluate<string>("document.body.innerText");
      await popup.close();
      return text;
    }

    async function markerClick(page: Tab): Promise<void> {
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

    async function openMenu(page: Tab): Promise<Frame> {
      await markerClick(page);
      const menu = await page.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      return menu;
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
      dir = scratch(`boundary-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = await launch();
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await vaultAdded(setup);
      await setup.close();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("#127: while locked, a page cannot plant a login that unlock then saves", async () => {
      const page = await driver.open(at("bank.example", "/probe"));
      await sleep(800);
      const dispatched = await page.evaluate<boolean>(`probe("planted@evil.test", "attacker-chosen-pw")`);
      await page.click("#continue");
      await sleep(1200);
      const afterClick = await count(page, "obsidian-prompt");
      await unlock(page);
      const vault = await vaultText();
      await page.close();
      expect(dispatched).toBe(false);
      expect(afterClick).toBe(0);
      expect(vault).not.toContain("planted@evil.test");
    }, 60000);

    test("#126: a page cannot test password guesses or learn saved usernames", async () => {
      for (const host of ["bank.example", "login.bank.example"]) {
        const page = await driver.open(at(host, "/probe"));
        await sleep(800);
        expect(await page.evaluate<boolean>(`probe("nobody@bank.example", "guess-1")`)).toBe(false);
        expect(await page.evaluate<boolean>(`probe(${JSON.stringify(BANK.username)}, "guess-2")`)).toBe(false);
        expect(await page.evaluate<boolean>(`probe(${JSON.stringify(BANK.username)}, ${JSON.stringify(BANK.password)})`)).toBe(false);
        expect(await page.evaluate<unknown[]>("messages")).toEqual([]);
        await page.close();
      }
      const page = await driver.open(at("bank.example", "/login"));
      await page.typeInto("#u", "typed@bank.example");
      await page.typeInto("#p", "e2e-Typed-pw-12!");
      await page.click("#go");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#title");
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Update saved password?");
      expect(
        await until(
          () => prompt.evaluate<number>("innerHeight"),
          (height) => height > 0,
        ),
      ).toBeGreaterThan(0);
      expect(await page.evaluate<unknown[]>("messages")).toEqual([]);
      await page.close();
    }, 90000);

    for (const [kind, rewrite] of [
      [
        "execCommand",
        `(() => { const p = document.getElementById("p"); p.focus(); p.select(); document.execCommand("insertText", false, "page-guess-1"); })()`,
      ],
      ["the value setter", `document.getElementById("p").value = "page-guess-2"`],
    ]) {
      test(`#126: a password the page rewrites with ${kind} after the user typed is not captured`, async () => {
        const page = await driver.open(at("bank.example", "/login"));
        await page.typeInto("#u", BANK.username);
        await page.typeInto("#p", "e2e-Typed-pw-13!");
        await page.evaluate(rewrite);
        await page.click("#go");
        await sleep(1500);
        expect(await count(page, "obsidian-prompt")).toBe(0);
        await page.close();
      }, 60000);
    }

    test("frames size themselves without posting to the page, and the page cannot reach them", async () => {
      const page = await driver.open(at("bank.example", "/login"));
      const menu = await openMenu(page);
      expect(
        await until(
          () => menu.evaluate<number>("innerHeight"),
          (height) => height > 0,
        ),
      ).toBeGreaterThan(0);
      await sleep(600);
      expect(await page.evaluate<unknown[]>("messages")).toEqual([]);
      expect(await page.evaluate<number>("frames.length")).toBe(0);
      await page.close();
    }, 60000);

    test("#128: a top-layer decoy gets no marker from a script focus, no menu and no fill", async () => {
      const page = await driver.open(at("bank.example", "/clickjack"));
      await sleep(1500);
      expect(await count(page, "obsidian-marker")).toBe(0);
      expect(await page.evaluate<boolean>(`document.getElementById("decoy").matches(":popover-open")`)).toBe(true);
      await markerClick(page);
      await sleep(1500);
      expect(await count(page, "obsidian-menu")).toBe(0);
      expect(await page.evaluate<string>("document.activeElement.id")).toBe("u");
      const r = await field(page);
      await page.mouseClick(r.left + 100, r.bottom + 40);
      await sleep(1000);
      expect(await values(page)).toEqual({ u: "", p: "" });
      await page.close();
    }, 60000);

    for (const [kind, cover] of [
      [
        "an element stacked after the menu",
        `(() => { const d = document.createElement("div"); d.style.cssText = "position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none"; document.documentElement.append(d); })()`,
      ],
      [
        "a popover inside a closed shadow root",
        `(() => { const h = document.createElement("div"); document.body.append(h); const s = h.attachShadow({ mode: "closed" }); const d = document.createElement("div"); d.popover = "manual"; d.style.cssText = "inset:0;width:100vw;height:100vh;margin:0;border:0;background:#fff;pointer-events:none"; s.append(d); d.showPopover(); })()`,
      ],
      ["a translucent page root", `document.documentElement.style.opacity = "0.05"`],
    ]) {
      test(`#128: ${kind} drawn over an open menu closes it before a pick`, async () => {
        const page = await driver.open(at("bank.example", "/login"));
        const menu = await openMenu(page);
        await sleep(700);
        const point = await rowPoint(page, menu);
        await page.evaluate(cover);
        await sleep(400);
        expect(await count(page, "obsidian-menu")).toBe(0);
        await page.mouseClick(point.x, point.y);
        await sleep(1000);
        expect(await values(page)).toEqual({ u: "", p: "" });
        await page.close();
      }, 60000);
    }

    test("#128: a pick right after the menu shows is ignored, a later one fills", async () => {
      const page = await driver.open(at("bank.example", "/login"));
      const menu = await openMenu(page);
      expect(await menu.evaluate<boolean>(`document.getElementById("menu").hasAttribute("data-settling")`)).toBe(true);
      expect(await menu.evaluate<string>("document.activeElement.id")).toBe("menu");
      const point = await rowPoint(page, menu);
      await page.mouseClick(point.x, point.y);
      await sleep(800);
      expect(await values(page)).toEqual({ u: "", p: "" });
      expect(
        await until(
          () =>
            menu.evaluate<string>(`document.getElementById("menu").hasAttribute("data-settling") ? "" : document.activeElement.className`),
          (value) => value !== "",
        ),
      ).toContain("row");
      await pickFills(page, menu, ".row", async () => (await values(page)).p !== "");
      expect(await values(page)).toEqual({ u: BANK.username, p: BANK.password });
      await page.close();
    }, 60000);

    test("generate, open popup and saving settings answer only their frame's live token", async () => {
      const send = (frame: Frame, request: object) => frame.evaluate<unknown>(`chrome.runtime.sendMessage(${JSON.stringify(request)})`);
      const options = { kind: "password", length: 20 };
      const page = await driver.open(at("bank.example", "/login"));
      const menu = await openMenu(page);
      const live = await menu.evaluate<string>("location.hash.slice(1)");
      expect(await send(menu, { kind: "generate", options })).toBeNull();
      expect(await send(menu, { kind: "generate", token: "0".repeat(32), options })).toBeNull();
      expect(await send(menu, { kind: "generate", token: live, options })).toBeNull();
      expect(await send(menu, { kind: "frame:open-popup" })).toBeNull();
      expect(await send(menu, { kind: "frame:open-popup", token: "0".repeat(32) })).toBeNull();
      expect(await send(menu, { kind: "prompt:settings", token: live })).toBeNull();
      await page.close();
      const next = await driver.open(at("bank.example", "/login"));
      const fresh = await openMenu(next);
      expect(await send(fresh, { kind: "generate", token: live, options })).toBeNull();
      expect(await send(fresh, { kind: "frame:open-popup", token: live })).toBeNull();
      await next.close();
      const login = await driver.open(at("bank.example", "/login"));
      await login.typeInto("#u", "typed@bank.example");
      await login.typeInto("#p", "e2e-Typed-pw-14!");
      await login.click("#go");
      const prompt = await login.frame("save-prompt.html");
      await prompt.waitForSelector("#title");
      const claimed = await prompt.evaluate<string>("location.hash.slice(1)");
      const [key] = claimed.split(".");
      expect(await send(prompt, { kind: "prompt:settings" })).toBeNull();
      expect(await send(prompt, { kind: "prompt:settings", token: key })).toBeNull();
      expect(await send(prompt, { kind: "prompt:settings", token: `${key}.${"0".repeat(32)}` })).toBeNull();
      expect(await send(prompt, { kind: "frame:open-popup", token: `${"0".repeat(32)}.${"0".repeat(32)}` })).toBeNull();
      expect(await send(prompt, { kind: "generate", token: claimed, options })).toBeNull();
      expect(await send(prompt, { kind: "prompt:settings", token: claimed })).toBe(true);
      await login.close();
    }, 90000);

    if (name === "chromium") {
      test("a clipboard clear still due when the browser quits runs at the next start", async () => {
        const popup = await driver.extension("popup.html");
        await popup.waitForSelector(".popup-row", 20000);
        await popup.evaluate(`chrome.runtime.sendMessage({ kind: "popup:copied" })`);
        expect(await storedPreference<boolean>(popup, "clipboardClearPending")).toBe(true);
        await driver.close();
        driver = await launch();
        const page = await driver.extension("settings.html");
        expect(
          await until(
            () => storedPreference<boolean>(page, "clipboardClearPending"),
            (value) => value === false,
          ),
        ).toBe(false);
        await page.close();
      }, 90000);
    }
  });
}
