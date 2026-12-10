import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch } from "./browsers.ts";
import { BANK, PASSWORD, vaultBytes } from "./fixture.ts";
import { serve } from "./server.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const server = serve();

afterAll(() => {
  server.stop(true);
});

const heading = (tab: Frame) => tab.evaluate<string>("document.querySelector('h1').textContent");
const text = (tab: Frame) => tab.evaluate<string>("document.body.innerText");
const count = (tab: Frame, selector: string) => tab.evaluate<number>(`document.querySelectorAll(${JSON.stringify(selector)}).length`);
const focused = (tab: Frame) => tab.evaluate<string>("document.activeElement.textContent.trim()");
const store = (tab: Frame, bytes: Uint8Array) =>
  tab.evaluate<void>(
    `(async () => { const bytes = Uint8Array.from(atob(${JSON.stringify(Buffer.from(bytes).toString("base64"))}), (c) => c.charCodeAt(0)); const db = await new Promise((resolve, reject) => { const request = indexedDB.open("obsidian", 1); request.onsuccess = () => resolve(request.result); request.onerror = () => reject(request.error); }); await new Promise((resolve, reject) => { const tx = db.transaction("store", "readwrite"); tx.objectStore("store").put(bytes, "vault"); tx.oncomplete = () => resolve(undefined); tx.onerror = () => reject(tx.error); }); db.close(); })()`,
  );

for (const name of browsers) {
  describe(name, () => {
    let driver: Driver;
    let dir: string;
    let cut: Uint8Array;

    beforeAll(async () => {
      dir = scratch(`${name}-unreadable`);
      const whole = vaultBytes(Number(server.port));
      cut = whole.slice(0, whole.length / 2);
      writeFileSync(join(dir, "vault.sqlite"), whole);
      writeFileSync(join(dir, "cut-short.sqlite"), cut);
      driver = name === "chromium" ? await chromiumDriver(dir, join(dist, "chromium")) : await firefoxDriver(dir, join(dist, "firefox"));
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("a vault file that is cut short is not added and is not called another kind of file", async () => {
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "cut-short.sqlite"));
      await setup.waitForSelector("#file-error");
      const page = await text(setup);
      expect(page).toContain(
        "cut-short.sqlite could not be read. The file is damaged or incomplete, or it is not an Obsidian vault file. Nothing was added.",
      );
      expect(page).toContain("If the command-line tool still opens your vault, choose the file from the path above.");
      expect(page).not.toContain("Exports from other password managers");
      expect(await setup.evaluate<string>("document.getElementById('choose').getAttribute('aria-describedby')")).toBe(
        "file-name file-error",
      );
      await setup.close();

      const again = await driver.extension("setup.html");
      await again.waitForSelector("#choose");
      expect(await heading(again)).toBe("Add your vault to this browser");
      await again.close();
    });

    test("an unlock that finds the copy damaged takes the password field away", async () => {
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.sqlite"));
      await setup.waitForSelector(".status--success");

      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await store(setup, cut);
      await setup.close();
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".banner.status--danger");
      expect(await heading(popup)).toBe("This vault cannot be read");
      expect(await count(popup, "#pw")).toBe(0);
      expect(await text(popup)).not.toContain("did not unlock");
      expect(await focused(popup)).toBe("Open settings");
      await popup.close();
    });

    test("a damaged copy is named in the popup, on the setup page and in Settings", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".banner.status--danger");
      expect(await heading(popup)).toBe("This vault cannot be read");
      expect(await count(popup, "input")).toBe(0);
      const said = await text(popup);
      expect(said).toContain("The copy in this browser is damaged. No password can unlock it.");
      expect(said).toContain("Remove the vault in Settings, then add your vault file again.");
      expect(said).toContain("Logins saved only in this browser may be lost. The file you added the vault from is not changed.");
      await popup.close();

      for (const page of ["setup.html", "setup.html?step=key", "setup.html?step=replace"]) {
        const setup = await driver.extension(page);
        await setup.waitForSelector(".banner.status--danger");
        expect(await heading(setup)).toBe("The vault in this browser cannot be read");
        expect(await count(setup, "#secret-key, #choose")).toBe(0);
        expect(await text(setup)).toContain("No password or Secret Key can unlock it.");
        await setup.close();
      }

      const settings = await driver.extension("settings.html");
      await settings.waitForSelector(".banner.status--danger");
      const shown = await text(settings);
      expect(shown).toContain("The vault in this browser cannot be read.");
      expect(shown).not.toContain("Obsidian is locked.");
      expect(shown).toContain("This copy is damaged. A saved copy is the same damaged file.");
      expect(await settings.evaluate<string>("document.querySelector('[role=alert] a').getAttribute('href')")).toBe(
        "#g-vault-in-this-browser",
      );
      expect(await count(settings, "#g-vault-in-this-browser")).toBe(1);
      await settings.close();
    });

    test("removing the damaged copy lets the vault be added and unlocked again", async () => {
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#remove");
      await settings.click("#remove");
      await settings.waitForSelector("dialog[open] .btn--danger");
      expect(await text(settings)).toContain("This copy is damaged. A saved copy is the same damaged file.");
      await settings.click("dialog[open] .btn--danger");
      await settings.waitForSelector("a[href='setup.html']");
      expect(await count(settings, "[role=alert]")).toBe(0);
      await settings.close();

      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.sqlite"));
      await setup.waitForSelector(".status--success");
      await setup.close();

      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      expect(await heading(popup)).toBe("Obsidian is locked");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      expect(await text(popup)).toContain(BANK.title);
      await popup.close();
    });
  });
}
