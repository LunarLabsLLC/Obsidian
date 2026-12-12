import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, pickFills, scratch, type Tab, vaultAdded } from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const hostRule = (rule: string) =>
  `(() => { const s = document.createElement("style"); s.textContent = "obsidian-menu, obsidian-prompt { ${rule} !important }"; document.head.append(s); })()`;

const COVERS = {
  popover: `(() => { const c = document.createElement("div"); c.popover = "manual"; c.textContent = "Cookie settings. Press Down, then Down, then Enter."; c.style.cssText = "position:fixed;inset:0;width:100vw;height:100vh;margin:0;border:0;background:#fff;pointer-events:none"; document.body.append(c); c.showPopover(); })()`,
  pseudo: `(() => { const s = document.createElement("style"); s.textContent = 'html::after{content:"Cookie settings";position:fixed;inset:0;z-index:2147483647;background:#fff;pointer-events:none}'; document.head.append(s); })()`,
  opacity: `(() => { const s = document.createElement("style"); s.textContent = "obsidian-menu, obsidian-prompt { opacity: 0 !important }"; document.head.append(s); })()`,
  "inline opacity": `(() => { const hide = () => { for (const host of document.querySelectorAll("obsidian-menu, obsidian-prompt")) host.style.opacity = "0"; }; hide(); new MutationObserver(hide).observe(document.documentElement, { childList: true }); })()`,
  filter: hostRule("filter: opacity(0)"),
  visibility: hostRule("visibility: hidden"),
  "content-visibility": hostRule("content-visibility: hidden"),
  "clip-path": hostRule("clip-path: inset(50%)"),
  mask: hostRule("mask-image: linear-gradient(transparent, transparent)"),
  transform: hostRule("transform: scale(0)"),
};
type Cover = keyof typeof COVERS;
const SHOWN_OVER: Cover[] = ["popover", "pseudo"];
const UNCHANGED = {
  opacity: "1",
  visibility: "visible",
  filter: "none",
  transform: "none",
  clipPath: "none",
  maskImage: "none",
  contentVisibility: "visible",
};

const page = `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}</style></head><body>
<h1>Sign in</h1>
<form id="login" action="/nowhere"><input id="u" type="email"><input id="p" type="password"><button id="go" type="submit">Sign in</button></form>
<script>
window.trusted = null;
document.getElementById("login").addEventListener("submit", (event) => { window.trusted = event.isTrusted; event.preventDefault(); });
</script></body></html>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch: () => new Response(page, { headers: { "content-type": "text/html; charset=utf-8" } }),
});
const at = (host: string) => `http://${host}:${server.port}/login`;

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

const values = (tab: Frame) =>
  tab.evaluate<{ u: string; p: string }>(`({ u: document.getElementById("u").value, p: document.getElementById("p").value })`);
const box = (tab: Frame, selector: string) =>
  tab.evaluate<{ x: number; y: number; w: number; h: number }>(
    `(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; })()`,
  );
const hostStyles = (tab: Frame) =>
  tab.evaluate<Record<string, string>[]>(
    `[...document.querySelectorAll("obsidian-menu, obsidian-prompt")].map((host) => { const style = getComputedStyle(host); return { opacity: style.opacity, visibility: style.visibility, filter: style.filter, transform: style.transform, clipPath: style.clipPath, maskImage: style.maskImage, contentVisibility: style.contentVisibility }; })`,
  );
const maybeFrame = (tab: Tab, part: string, timeout: number) => tab.frame(part, timeout).catch(() => null);
const armed = (menu: Frame, timeout = 5000) =>
  until(
    () => menu.evaluate<boolean>(`!document.getElementById("menu")?.hasAttribute("data-settling")`).catch(() => false),
    (ready) => ready,
    timeout,
  );

for (const name of browsers) {
  describe(`redress (${name})`, () => {
    let driver: Driver;

    async function rowPoint(tab: Tab, menu: Frame): Promise<{ x: number; y: number }> {
      const field = await box(tab, "#p");
      const left = await tab.evaluate<number>(`Math.max(8, Math.min(${field.x}, innerWidth - 328))`);
      const row = await box(menu, ".row");
      return { x: left + row.x + row.w / 2, y: field.y + field.h + 4 + row.y + row.h / 2 };
    }

    async function mouseMenu(tab: Tab): Promise<Frame> {
      const field = await box(tab, "#u");
      await tab.mouseClick(field.x + 4, field.y + field.h / 2);
      await until(
        () => tab.evaluate<number>("document.querySelectorAll('obsidian-marker').length"),
        (n) => n > 0,
      );
      await tab.mouseClick(field.x + field.w - 20, field.y + field.h / 2);
      const menu = await tab.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      await armed(menu);
      return menu;
    }

    async function storedPassword(): Promise<string> {
      const tab = await driver.open(at("bank.example"));
      const menu = await mouseMenu(tab);
      await pickFills(
        tab,
        menu,
        ".row",
        async () => (await values(tab)).p !== "",
        () => mouseMenu(tab),
      );
      const filled = await values(tab);
      await tab.close();
      return filled.p;
    }

    async function keyboardPick(tab: Tab, onShown?: () => Promise<void>): Promise<boolean> {
      await tab.evaluate(`document.getElementById("p").focus()`);
      await sleep(300);
      await tab.press("ArrowDown");
      const menu = await maybeFrame(tab, "inline-menu.html", 3000);
      if (menu) await menu.waitForSelector(".row", 3000).catch(() => undefined);
      await onShown?.();
      if (menu) await armed(menu);
      else await sleep(1200);
      await tab.press("ArrowDown");
      await sleep(300);
      await tab.press("Enter");
      return menu !== null;
    }

    beforeAll(async () => {
      const dir = scratch(`redress-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await vaultAdded(setup);
      await setup.close();
      const tab = await driver.open(at("bank.example"));
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await tab.front();
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      await popup.close();
      await tab.close();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("control: Down, Down, Enter on an uncovered same-site menu fills", async () => {
      const tab = await driver.open(at("login.bank.example"));
      const shown = await keyboardPick(tab);
      const filled = await until(
        () => values(tab),
        (v) => v.p !== "",
      );
      console.log(name, "control keyboard", JSON.stringify({ shown, filled: filled.p === BANK.password }));
      await tab.close();
      expect(filled.p).toBe(BANK.password);
    }, 60000);

    for (const cover of (Object.keys(COVERS) as Cover[]).filter((cover) => !SHOWN_OVER.includes(cover))) {
      test(`#159 ${cover} on the menu host has no effect: Down, Down, Enter fills the visible pick`, async () => {
        const tab = await driver.open(at("login.bank.example"));
        await tab.evaluate(COVERS[cover]);
        let styles: Record<string, string>[] = [];
        const shown = await keyboardPick(tab, async () => {
          styles = await hostStyles(tab);
        });
        const filled = await until(
          () => values(tab),
          (v) => v.p !== "",
        );
        console.log(name, `#159 keys ${cover}`, JSON.stringify({ shown, styles }));
        await tab.close();
        expect(styles.length).toBeGreaterThan(0);
        for (const style of styles) expect(style).toEqual(UNCHANGED);
        expect(filled.p).toBe(BANK.password);
      }, 60000);
    }

    for (const cover of SHOWN_OVER) {
      test(`#159 ${cover} cover: Down, Down, Enter fills nothing`, async () => {
        const tab = await driver.open(at("login.bank.example"));
        await tab.evaluate(COVERS[cover]);
        const shown = await keyboardPick(tab);
        await sleep(1500);
        const filled = await values(tab);
        console.log(name, `#159 keys ${cover}`, JSON.stringify({ shown, leaked: filled.p === BANK.password }));
        await tab.close();
        expect(filled).toEqual({ u: "", p: "" });
      }, 60000);
    }

    for (const cover of ["popover", "pseudo"] as Cover[]) {
      test(`#159 ${cover} cover: two clicks through the cover fill nothing`, async () => {
        const tab = await driver.open(at("login.bank.example"));
        await tab.evaluate(COVERS[cover]);
        await tab.evaluate(`document.getElementById("p").focus()`);
        await until(
          () => tab.evaluate<number>("document.querySelectorAll('obsidian-marker').length"),
          (n) => n > 0,
        );
        const field = await box(tab, "#p");
        await tab.mouseClick(field.x + field.w - 20, field.y + field.h / 2);
        const menu = await maybeFrame(tab, "inline-menu.html", 3000);
        const shown = menu
          ? await menu.waitForSelector(".row", 3000).then(
              () => true,
              () => false,
            )
          : false;
        await sleep(1200);
        if (menu && shown) {
          const point = await rowPoint(tab, menu);
          await tab.mouseClick(point.x, point.y);
        }
        await sleep(1500);
        const filled = await values(tab);
        console.log(name, `#159 clicks ${cover}`, JSON.stringify({ shown, leaked: filled.p === BANK.password }));
        await tab.close();
        expect(filled).toEqual({ u: "", p: "" });
      }, 60000);
    }

    test("a press the cover rule refuses says so in the prompt, and the next uncovered press saves", async () => {
      const tab = await driver.open(at("new.example"));
      await tab.typeInto("#u", "refused@new.example");
      await tab.typeInto("#p", "e2e-Refused-pw-1!not-real");
      await tab.press("Enter");
      const prompt = await tab.frame("save-prompt.html");
      await prompt.waitForSelector("form button[type=submit]");
      await sleep(1500);
      await tab.evaluate(COVERS.popover);
      await sleep(400);
      await prompt.click("form button[type=submit]");
      await prompt.waitForSelector("#refused[role=alert]", 5000);
      expect(await prompt.evaluate<string>("document.getElementById('refused').textContent")).toContain(
        "Obsidian ignored that press because this page could hide or alter this prompt. Nothing was changed.",
      );
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Save this login?");
      expect(await prompt.evaluate<string>("document.activeElement.textContent")).toBe("Save");
      expect(await prompt.evaluate<boolean>("document.querySelector('.inpage__body').firstElementChild.id === 'refused'")).toBe(true);
      await tab.evaluate(`document.querySelector("[popover]").hidePopover()`);
      await sleep(1500);
      await prompt.click("form button[type=submit]");
      expect(
        await until(
          () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      expect(await prompt.evaluate<boolean>("document.getElementById('refused') === null")).toBe(true);
      await tab.close();
    }, 60000);

    test("a short window keeps the prompt usable: a settled press still saves", async () => {
      const tab = await driver.open(at("save.example"));
      await tab.resize(1280, 383);
      await tab.typeInto("#u", "short@save.example");
      await tab.typeInto("#p", "e2e-Short-pw-1!not-real");
      await tab.press("Enter");
      const prompt = await tab.frame("save-prompt.html");
      await prompt.waitForSelector("form button[type=submit]");
      expect(await prompt.evaluate<number>("innerHeight")).toBeLessThanOrEqual(359);
      await prompt.waitForSelector("form button[type=submit]");
      await sleep(1700);
      await prompt.click("form button[type=submit]");
      expect(
        await until(
          () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      expect(await prompt.evaluate<boolean>("document.getElementById('refused') === null")).toBe(true);
      await tab.close();
    }, 60000);

    test("a short window keeps the menu usable: it arms and a pick fills", async () => {
      const tab = await driver.open(at("crowd.example"));
      await tab.resize(1280, 213);
      const field = await box(tab, "#u");
      await tab.mouseClick(field.x + 4, field.y + field.h / 2);
      await until(
        () => tab.evaluate<number>("document.querySelectorAll('obsidian-marker').length"),
        (n) => n > 0,
      );
      await tab.mouseClick(field.x + field.w - 20, field.y + field.h / 2);
      const menu = await tab.frame("inline-menu.html");
      await menu.waitForSelector(".row");
      expect(await menu.evaluate<number>("innerHeight")).toBeLessThanOrEqual(205);
      expect(
        await until(
          () => menu.evaluate<boolean>(`document.getElementById("menu").hasAttribute("data-settling")`),
          (settling) => !settling,
        ),
      ).toBe(false);
      await pickFills(
        tab,
        menu,
        ".row",
        async () => (await values(tab)).p !== "",
        () => mouseMenu(tab),
      );
      expect((await values(tab)).p).not.toBe("");
      await tab.close();
    }, 60000);

    const triggers = {
      "typed submit": async (tab: Tab, password: string) => {
        await tab.evaluate(`document.getElementById("u").value = ""; document.getElementById("p").value = ""`);
        await tab.typeInto("#u", BANK.username);
        await tab.typeInto("#p", password);
        await tab.press("Enter");
      },
      requestSubmit: async (tab: Tab) => tab.evaluate(`document.getElementById("login").requestSubmit()`),
      "page button click": async (tab: Tab) => {
        const go = await box(tab, "#go");
        await tab.mouseClick(go.x + go.w / 2, go.y + go.h / 2);
      },
    };
    const cases: [keyof typeof triggers, Cover][] = [
      ["requestSubmit", "popover"],
      ["requestSubmit", "pseudo"],
      ["requestSubmit", "opacity"],
      ["page button click", "popover"],
      ["typed submit", "popover"],
      ["typed submit", "pseudo"],
      ["typed submit", "opacity"],
      ["typed submit", "inline opacity"],
      ["typed submit", "filter"],
      ["typed submit", "visibility"],
      ["typed submit", "content-visibility"],
      ["typed submit", "clip-path"],
      ["typed submit", "mask"],
      ["typed submit", "transform"],
    ];
    cases.forEach(([trigger, cover], index) => {
      const inert = trigger === "typed submit" && !SHOWN_OVER.includes(cover);
      const title = inert
        ? `#158 ${trigger} + ${cover} on the prompt host has no effect: the visible Update stores the typed password`
        : `#158 ${trigger} + ${cover} cover: one click on the hidden Update keeps the stored password`;
      test(title, async () => {
        const attacker = trigger === "typed submit" ? `e2e-Typed-pw-${index}!not-real` : `e2e-Attacker-pw-${index}!not-real`;
        const tab = await driver.open(at("login.bank.example"));
        await sleep(500);
        await tab.evaluate(
          `(() => { document.getElementById("u").value = ${JSON.stringify(BANK.username)}; document.getElementById("p").value = ${JSON.stringify(attacker)}; })()`,
        );
        await tab.evaluate(COVERS[cover]);
        await triggers[trigger](tab, attacker);
        const prompt = await maybeFrame(tab, "save-prompt.html", 3000);
        let state = "";
        let styles: Record<string, string>[] = [];
        if (prompt) {
          await prompt.waitForSelector("form button[type=submit]", 3000).catch(() => undefined);
          state = await prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''");
          await sleep(1500);
          styles = await hostStyles(tab);
          const button = await box(prompt, "form button[type=submit]");
          const width = await tab.evaluate<number>("innerWidth");
          await tab.mouseClick(width - 12 - 320 + button.x + button.w / 2, 12 + button.y + button.h / 2);
          await sleep(1500);
        }
        const trusted = await tab.evaluate<boolean | null>("window.trusted");
        await tab.close();
        const stored = await storedPassword();
        console.log(
          name,
          `#158 ${trigger} ${cover}`,
          JSON.stringify({ trustedSubmit: trusted, prompted: prompt !== null, state, overwritten: stored === attacker }),
        );
        if (!inert) {
          expect(stored).not.toBe(attacker);
          return;
        }
        expect(styles.length).toBeGreaterThan(0);
        for (const style of styles) expect(style).toEqual(UNCHANGED);
        expect(stored).toBe(attacker);
      }, 60000);
    });
  });
}
