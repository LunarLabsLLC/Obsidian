import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, firefoxDriver, scratch, type Tab, until, vaultAdded } from "./browsers.ts";
import { PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const MISSED =
  "Obsidian made no offer to save the password entered here. It offers only a password that was hidden both while you typed or pasted it and when you signed in.";

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}iframe{width:420px;height:320px}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const fields = `<input id="u" type="email"><input id="p" type="password"><button id="eye" type="button">Show</button>`;
const eye = `<script>document.getElementById("eye").addEventListener("click", () => { const p = document.getElementById("p"); p.type = p.type === "password" ? "text" : "password"; });</script>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/form")
      return doc(
        `<form id="login" action="/nowhere">${fields}<button id="go" type="submit">Sign in</button><button id="plain" type="button">Continue</button></form>${eye}<script>document.getElementById("login").addEventListener("submit", (event) => event.preventDefault());</script>`,
      );
    if (url.pathname === "/loose")
      return doc(`${fields}<button id="plain" type="button">Sign in</button><div id="role" role="button" tabindex="0">Sign in</div>${eye}`);
    if (url.pathname === "/frame") return doc(`<iframe id="child" src="${url.searchParams.get("src")}"></iframe>`);
    return new Response("not found", { status: 404 });
  },
});
const at = (host: string, path: string) => `http://${host}:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

for (const name of browsers) {
  describe(`missed sign-in (${name})`, () => {
    let driver: Driver;

    async function popupOn(page: Tab, host: string): Promise<Tab> {
      await sleep(300);
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("[role=searchbox]");
      await page.front();
      await popup.typeInto("[role=searchbox]", "x");
      await popup.press("Backspace");
      expect(
        await until(
          () => popup.evaluate<string>("document.querySelector('.group-head .ident, .empty .ident')?.textContent ?? ''"),
          (site) => site === host,
        ),
      ).toBe(host);
      return popup;
    }

    async function said(page: Tab, host = "new.example"): Promise<string | null> {
      const popup = await popupOn(page, host);
      const text = await popup.evaluate<string | null>("document.getElementById('missed')?.textContent ?? null");
      await popup.close();
      return text;
    }

    async function typed(path: string, host = "new.example"): Promise<Tab> {
      const page = await driver.open(at(host, path));
      await page.typeInto("#u", "sam@new.example");
      await page.typeInto("#p", "e2e-Missed-pw-17!");
      return page;
    }

    async function unlock(): Promise<void> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      await popup.close();
    }

    beforeAll(async () => {
      const dir = scratch(`missed-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await vaultAdded(setup);
      await setup.close();
      await unlock();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    const missed: [string, () => Promise<Tab>][] = [
      [
        "a password typed while shown and hidden again before the sign-in",
        async () => {
          const page = await driver.open(at("new.example", "/form"));
          await page.click("#eye");
          await page.typeInto("#p", "e2e-Missed-pw-17!");
          await page.click("#eye");
          await page.click("#go");
          return page;
        },
      ],
      [
        "a password whose last character was typed while shown",
        async () => {
          const page = await typed("/form");
          await page.click("#eye");
          await page.typeInto("#p", "9");
          await page.click("#eye");
          await page.click("#go");
          return page;
        },
      ],
      [
        "a click on a button outside a form",
        async () => {
          const page = await typed("/loose");
          await page.click("#plain");
          return page;
        },
      ],
      [
        "a click on a role=button element",
        async () => {
          const page = await typed("/loose");
          await page.click("#role");
          return page;
        },
      ],
      [
        "a click on a type=button inside a form",
        async () => {
          const page = await typed("/form");
          await page.click("#plain");
          return page;
        },
      ],
      [
        "Enter in the username field of a page with no form",
        async () => {
          const page = await typed("/loose");
          await page.typeInto("#u", "x");
          await page.press("Enter");
          return page;
        },
      ],
    ];

    for (const [how, signIn] of missed) {
      test(`${how} gets no offer, draws nothing in the page, and the popup says why`, async () => {
        const page = await signIn();
        expect(await said(page)).toBe(MISSED);
        expect(await page.evaluate<number>("document.querySelectorAll('obsidian-prompt').length")).toBe(0);
        expect(page.frames().length).toBe(1);
        await page.close();
      });
    }

    test("the paragraph sits between the title and the button of the empty state", async () => {
      const page = await typed("/loose");
      await page.click("#plain");
      const popup = await popupOn(page, "new.example");
      expect(
        await popup.evaluate<string[]>("[...document.querySelector('.empty').children].map((el) => el.id || el.className || el.localName)"),
      ).toEqual(["empty__title", "missed", "div"]);
      expect(await popup.evaluate<string>("document.querySelector('.empty__title').textContent")).toBe("No saved login for new.example");
      expect(await popup.evaluate<string>("document.querySelector('.empty .btn--primary').textContent")).toBe("New login for this site");
      await popup.close();
      await page.close();
    });

    test("a sign-in that is offered clears it", async () => {
      const page = await typed("/form");
      await page.click("#plain");
      expect(await said(page)).toBe(MISSED);
      await page.click("#go");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#title");
      expect(await said(page)).toBeNull();
      await page.click("#plain");
      expect(await said(page)).toBeNull();
      await page.close();
    });

    test("another site in the tab clears it", async () => {
      const page = await typed("/loose");
      await page.click("#plain");
      expect(await said(page)).toBe(MISSED);
      await page.goto(at("save.example", "/loose"));
      await page.waitForSelector("#u");
      expect(await said(page, "save.example")).toBeNull();
      await page.goto(at("new.example", "/loose"));
      await page.waitForSelector("#u");
      expect(await said(page)).toBeNull();
      await page.close();
    });

    test("locking the vault clears it", async () => {
      const page = await typed("/loose");
      await page.click("#plain");
      expect(await said(page)).toBe(MISSED);
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("button[aria-label=Lock]");
      await popup.click("button[aria-label=Lock]");
      await popup.waitForSelector("#pw");
      await popup.close();
      await unlock();
      expect(await said(page)).toBeNull();
      await page.close();
    });

    test("a site with a saved login gets no paragraph", async () => {
      const page = await typed("/loose", "bank.example");
      await page.click("#plain");
      const popup = await popupOn(page, "bank.example");
      expect(await popup.evaluate<number>("document.querySelectorAll('.popup-row .row--two').length")).toBeGreaterThan(0);
      expect(await popup.evaluate<boolean>("document.body.textContent.includes('made no offer')")).toBe(false);
      await popup.close();
      await page.close();
    });

    test("with offers turned off the popup says nothing, and says it again when they are back on", async () => {
      const page = await typed("/loose");
      await page.click("#plain");
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#offer");
      const switched = async (announced: string) => {
        await settings.click("#offer");
        const live = () => settings.evaluate<string>("document.getElementById('live')?.textContent ?? ''");
        expect(await until(live, (text) => text === announced)).toBe(announced);
      };
      await switched("Save prompts off");
      expect(await said(page)).toBeNull();
      await switched("Save prompts on");
      expect(await said(page)).toBe(MISSED);
      await settings.close();
      await page.close();
    });

    test("a click made by the page, and a sign-in in a cross-site frame, set nothing", async () => {
      const page = await typed("/loose");
      await page.evaluate("document.getElementById('plain').click()");
      await page.evaluate(`document.getElementById("u").dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", bubbles: true }))`);
      expect(await said(page)).toBeNull();
      await page.close();

      const outer = await driver.open(at("save.example", `/frame?src=${encodeURIComponent(at("new.example", "/loose"))}`));
      const child = await outer.frame(`new.example:${server.port}/loose`);
      await child.waitForSelector("#p");
      const focused = await until(
        async () => {
          await child.click("#p");
          return child.evaluate<string>("document.activeElement.id");
        },
        (id) => id === "p",
      );
      expect(focused).toBe("p");
      for (const key of "frame-pw-7") await outer.press(key);
      expect(await child.evaluate<string>("document.getElementById('p').value")).toBe("frame-pw-7");
      await child.click("#plain");
      expect(await said(outer, "save.example")).toBeNull();
      await outer.close();
    });
  });
}
