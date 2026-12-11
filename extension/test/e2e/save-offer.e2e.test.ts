import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const USERNAME = "sam@new.example";
const TYPED = "e2e-Offer-pw-21!not-real";

const doc = (body: string) =>
  new Response(
    `<!doctype html><html><head><meta charset="utf-8"><style>body{font:15px Arial;margin:40px}input{display:block;width:280px;height:32px;margin:0 0 12px}</style></head><body>${body}</body></html>`,
    { headers: { "content-type": "text/html; charset=utf-8" } },
  );

const fields = `<div id="fields"><input id="u" type="email"><input id="p" type="password"></div>`;
const eye = `<button id="eye" type="button">Show password</button>
<script>document.getElementById("eye").addEventListener("click", () => { const p = document.getElementById("p"); p.type = p.type === "password" ? "text" : "password"; });</script>`;
const banner = `<button id="accept" type="button">Accept cookies</button>`;
const leaves = (selector: string, after: number, how = "remove") =>
  `<script>document.querySelector(${JSON.stringify(selector)}).addEventListener("click", () => setTimeout(() => { ${
    how === "remove" ? `document.getElementById("fields").remove()` : `document.getElementById("fields").style.display = "none"`
  }; }, ${after}));</script>`;

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    if (url.pathname === "/script")
      return doc(`<h1>Sign in</h1>${fields}<button id="go" type="button">Sign in</button>${eye}${banner}${leaves("#go", 50)}`);
    if (url.pathname === "/role")
      return doc(`<h1>Sign in</h1>${fields}<div id="go" role="button" tabindex="0">Sign in</div>${leaves("#go", 50)}`);
    if (url.pathname === "/inform")
      return doc(
        `<h1>Sign in</h1><form id="login" action="/nowhere">${fields}<button id="go" type="button">Sign in</button></form>${leaves("#go", 50, "hide")}`,
      );
    if (url.pathname === "/submits")
      return doc(
        `<h1>Sign in</h1><form id="login" action="/nowhere">${fields}<button id="go" type="button">Sign in</button><button id="real" type="submit">Submit</button></form>${leaves("#go", 50)}`,
      );
    if (url.pathname === "/fails")
      return doc(
        `<h1>Sign in</h1>${fields}<button id="go" type="button">Sign in</button><p id="error" hidden>Wrong password</p>
<script>document.getElementById("go").addEventListener("click", () => { document.getElementById("error").hidden = false; });</script>`,
      );
    if (url.pathname === "/late")
      return doc(`<h1>Sign in</h1>${fields}<button id="go" type="button">Sign in</button>${leaves("#go", 6000)}`);
    if (url.pathname === "/away")
      return doc(
        `<h1>Sign in</h1>${fields}<button id="go" type="button">Sign in</button>
<script>document.getElementById("go").addEventListener("click", () => { location.href = "/welcome"; });</script>`,
      );
    if (url.pathname === "/welcome") return doc(`<h1 id="welcome">Signed in</h1>`);
    return new Response("not found", { status: 404 });
  },
});
const at = (path: string) => `http://new.example:${server.port}${path}`;

afterAll(() => {
  server.stop(true);
});

for (const name of browsers) {
  describe(`save offer outside a form (${name})`, () => {
    let driver: Driver;

    async function signedIn(path: string): Promise<Tab> {
      const page = await driver.open(at(path));
      await page.typeInto("#u", USERNAME);
      await page.typeInto("#p", TYPED);
      return page;
    }

    async function offer(page: Tab): Promise<Frame> {
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#title");
      return prompt;
    }

    async function noOffer(page: Tab): Promise<boolean> {
      return page.frame("save-prompt.html", 500).then(
        () => false,
        () => true,
      );
    }

    beforeAll(async () => {
      const dir = scratch(`save-offer-${name}`);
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

    const offered: [string, string][] = [
      ["a button outside a form whose script removes the field", "/script"],
      ["a role=button element whose script removes the field", "/role"],
      ["a button in a form with no submit control whose script hides the field", "/inform"],
    ];

    for (const [how, path] of offered) {
      test(`#189: ${how} offers to save the typed login`, async () => {
        const page = await signedIn(path);
        await page.click("#go");
        const prompt = await offer(page);
        expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Save this login?");
        expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe(USERNAME);
        expect(await prompt.evaluate<string>("document.body.innerText")).not.toContain(TYPED);
        await page.close();
      }, 60000);
    }

    test("#189: Enter in the password field of a page with no form still offers", async () => {
      const page = await signedIn("/fails");
      await page.press("Enter");
      const prompt = await offer(page);
      expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe(USERNAME);
      await page.close();
    }, 60000);

    const refused: [string, string, string][] = [
      ["a press on show password", "/script", "#eye"],
      ["a press on a cookie banner", "/script", "#accept"],
      ["a sign-in that fails and leaves the form in place", "/fails", "#go"],
      ["a field that leaves more than five seconds after the press", "/late", "#go"],
      ["a form that has a submit control", "/submits", "#go"],
    ];

    for (const [how, path, selector] of refused) {
      test(`#189: ${how} offers nothing`, async () => {
        const page = await signedIn(path);
        await page.click(selector);
        await sleep(1500);
        expect(await noOffer(page)).toBe(true);
        await sleep(6000);
        expect(await noOffer(page)).toBe(true);
        await page.close();
      }, 60000);
    }

    test("#189: a press that navigates away offers the login on the next page in Chromium only", async () => {
      const page = await signedIn("/away");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      if (name === "chromium") {
        const prompt = await offer(page);
        expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe(USERNAME);
      } else {
        expect(await noOffer(page)).toBe(true);
      }
      await page.close();
    }, 60000);

    test("#189: a press made by the page offers nothing", async () => {
      const page = await signedIn("/script");
      await page.evaluate("document.getElementById('go').click()");
      await sleep(1500);
      expect(await noOffer(page)).toBe(true);
      await page.close();
    }, 60000);
  });
}
