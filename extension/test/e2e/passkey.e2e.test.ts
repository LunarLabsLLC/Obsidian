import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab, until, vaultAdded } from "./browsers.ts";
import { PASSWORD, vaultBytes } from "./fixture.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

const server = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const url = new URL(request.url);
    const local = `http://localhost:${url.port}`;
    const cross = `http://127.0.0.1:${url.port}`;
    const body =
      url.pathname === "/policy"
        ? `<iframe src="${local}/same-origin"></iframe>
           <iframe src="${cross}/cross-without-policy"></iframe>
           <iframe src="${cross}/cross-with-policy" allow="publickey-credentials-create *"></iframe>`
        : `<h1>Passkey</h1><button id="activate">Activate frame</button>
           <script>
             window.initialActivation = navigator.userActivation?.isActive === true;
             document.querySelector("#activate").addEventListener("click", (event) => {
               window.clickActivation = event.isTrusted && navigator.userActivation?.isActive === true;
             });
           </script>`;
    return new Response(`<!doctype html><html><head><meta charset="utf-8"><title>Passkey</title></head><body>${body}</body></html>`, {
      headers: { "content-type": "text/html; charset=utf-8" },
    });
  },
});

afterAll(() => {
  server.stop(true);
});

const register = `chrome.scripting.registerContentScripts([
  { id: "passkey", js: ["passkey.js"], matches: ["http://localhost/*"], runAt: "document_start", allFrames: true, world: "ISOLATED" },
  { id: "passkey-page", js: ["passkey-page.js"], matches: ["http://localhost/*"], runAt: "document_start", allFrames: true, world: "MAIN" },
]).then(() => true)`;

const creation = (publicKey: string) =>
  `window.outcome = undefined; navigator.credentials.create({ publicKey: ${publicKey} }).then((credential) => { window.outcome = "credential:" + credential?.type; }, (error) => { window.outcome = error.name + ": " + error.message; }); true`;
const valid = `{ challenge: new Uint8Array(32), rp: { name: "Localhost" }, user: { id: new Uint8Array([1, 2, 3, 4]), name: "ada", displayName: "Ada" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }] }`;

for (const name of browsers) {
  describe(`passkey page hook (${name})`, () => {
    let driver: Driver;

    async function popup(): Promise<Tab> {
      const tab = await driver.extension("popup.html");
      await tab.waitForSelector("#pw, .popup-row", 20000);
      return tab;
    }

    async function outcome(page: Tab, ms?: number): Promise<string> {
      return until(
        () => page.evaluate<string | null>("window.outcome ?? null"),
        (value) => value !== null,
        ms,
      ) as Promise<string>;
    }

    beforeAll(async () => {
      const dir = scratch(`passkey-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      driver = name === "firefox" ? await firefoxDriver(dir, join(dist, "firefox")) : await chromiumDriver(dir, join(dist, "chromium"));
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await vaultAdded(setup);
      expect(await setup.evaluate<boolean>(register)).toBe(true);
      await setup.close();
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("the hook in the page's main world answers malformed creation options itself", async () => {
      const page = await driver.open(`http://localhost:${server.port}/`);
      await page.evaluate(
        creation(`{ challenge: new Uint8Array(32), rp: { name: "Localhost" }, user: { id: new Uint8Array(4), name: "ada" } }`),
      );
      expect(await outcome(page)).toBe("TypeError: The publicKey creation options are not valid.");
      expect(await page.evaluate<string[]>("Object.keys(window).filter((key) => /obsidian|passkey/i.test(key))")).toEqual([]);
      expect(
        await page.evaluate<number>(
          `(() => { let heard = 0; addEventListener("obsidian-passkey-token", () => heard++); dispatchEvent(new CustomEvent("obsidian-passkey-hello")); return heard; })()`,
        ),
      ).toBe(0);
      await page.close();
    });

    test("reports native passkey creation policy and activation in embedded frames", async () => {
      const page = await driver.open(`http://localhost:${server.port}/policy`);
      try {
        const same = await page.frame("/same-origin");
        const cross = await page.frame("/cross-without-policy");
        const allowed = await page.frame("/cross-with-policy");
        const policy = (frame: Frame) =>
          frame.evaluate<boolean | null>(`(() => {
            const policy = document.permissionsPolicy ?? document.featurePolicy;
            const feature = "publickey-credentials-create";
            if (!policy?.allowsFeature || (policy.features && !policy.features().includes(feature))) return null;
            return policy.allowsFeature(feature);
          })()`);

        if (name === "chromium") {
          expect(await policy(same)).toBe(true);
          expect(await policy(cross)).toBe(false);
          expect(await policy(allowed)).toBe(true);
        } else {
          expect(await policy(cross)).toBeNull();
          expect(await policy(allowed)).toBeNull();
        }
        await allowed.waitForSelector("#activate");
        expect(await allowed.evaluate<boolean>("window.initialActivation")).toBe(false);
        const activated = await until(
          async () => {
            await allowed.click("#activate");
            return allowed.evaluate<boolean | null>("window.clickActivation ?? null");
          },
          (value) => value !== null,
        );
        expect(activated).toBe(true);
      } finally {
        await page.close();
      }
    });

    test("a creation reaches the background ceremony and locking the vault refuses it in the page", async () => {
      const unlock = await popup();
      await unlock.typeInto("#pw", PASSWORD);
      await unlock.press("Enter");
      await unlock.waitForSelector(".popup-row", 20000);
      await unlock.close();

      const page = await driver.open(`http://localhost:${server.port}/`);
      await page.evaluate(creation(valid));
      await sleep(1500);
      expect(await page.evaluate<string | null>("window.outcome ?? null")).toBeNull();

      const lock = await popup();
      expect(await lock.evaluate<boolean>(`chrome.runtime.sendMessage({ kind: "popup:lock" })`)).toBe(true);
      await lock.close();
      expect(await outcome(page)).toStartWith("NotAllowedError: ");
      await page.close();
    });
  });
}
