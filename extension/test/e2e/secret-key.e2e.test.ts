import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  chromiumDriver,
  type Driver,
  type Frame,
  firefoxDriver,
  scratch,
  storedPreference,
  type Tab,
  until,
  vaultAdded,
} from "./browsers.ts";
import { accountVaultBytes, BANK, PASSWORD } from "./fixture.ts";
import { serve } from "./server.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const server = serve();

afterAll(() => {
  server.stop(true);
});

const heading = (tab: Frame) => tab.evaluate<string>("document.querySelector('h1').textContent");
const text = (tab: Frame) => tab.evaluate<string>("document.body.innerText");
const keyError = (tab: Frame) => tab.evaluate<string>("document.getElementById('key-error-text')?.textContent ?? ''");
const keyValue = (tab: Frame) => tab.evaluate<string>("document.getElementById('secret-key').value");
const setKey = (tab: Frame, value: string) =>
  tab.evaluate<void>(
    `(() => { const el = document.getElementById("secret-key"); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event("input", { bubbles: true })); })()`,
  );
const clickText = (tab: Frame, selector: string, label: string) =>
  tab.evaluate<void>(
    `[...document.querySelectorAll(${JSON.stringify(selector)})].find((el) => el.textContent.includes(${JSON.stringify(label)})).click()`,
  );

for (const name of browsers) {
  describe(name, () => {
    let driver: Driver;
    let dir: string;
    let secretKey: string;
    const groups = () => secretKey.replace(/^S1-/, "");

    beforeAll(async () => {
      dir = scratch(`${name}-secret-key`);
      const made = accountVaultBytes(Number(server.port));
      secretKey = made.secretKey;
      writeFileSync(join(dir, "vault.sqlite"), made.bytes);
      driver = name === "chromium" ? await chromiumDriver(dir, join(dist, "chromium")) : await firefoxDriver(dir, join(dist, "firefox"));
    }, 240000);

    afterAll(async () => {
      await driver?.close();
    });

    test("a vault made with a Secret Key asks for the key before it is added", async () => {
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "vault.sqlite"));
      await setup.waitForSelector("#secret-key");
      expect(await heading(setup)).toBe("Enter the Secret Key for this vault");
      const lead = await text(setup);
      expect(lead).toContain("vault.sqlite is protected by a master password and a Secret Key");
      expect(lead).toContain("on the line that starts with Secret Key");
      expect(await setup.evaluate<number>("document.querySelectorAll('input[type=password]').length")).toBe(0);
      expect(await setup.evaluate<string>("document.getElementById('key-count').textContent")).toBe("0 / 32");

      await setKey(setup, groups().toLowerCase().replace(/-/g, " "));
      expect(await keyValue(setup)).toBe(groups());
      expect(await setup.evaluate<string>("document.getElementById('key-count').textContent")).toBe("32 / 32");

      await setKey(setup, groups().slice(0, 33));
      await setup.click("#key-submit");
      await setup.waitForSelector("#key-error:not([hidden])");
      expect(await keyError(setup)).toBe("The Secret Key has 32 characters after S1. This one has 27.");
      expect(await setup.evaluate<string>("document.getElementById('secret-key').getAttribute('aria-invalid')")).toBe("true");
      expect(await setup.evaluate<string>("document.activeElement.id")).toBe("secret-key");
      const nothingStored = await driver.extension("setup.html");
      await nothingStored.waitForSelector("#choose");
      expect(await heading(nothingStored)).toBe("Add your vault to this browser");
      await nothingStored.close();

      const wrong = `${groups().slice(0, -1)}${groups().endsWith("0") ? "1" : "0"}`;
      await setKey(setup, wrong);
      await setup.click("#key-submit");
      await setup.waitForSelector("#key-error:not([hidden])");
      expect(await keyError(setup)).toContain("This key does not pass its check for this vault.");
      expect(await keyError(setup)).toContain("Nothing was added.");

      await setKey(setup, groups());
      expect(await keyError(setup)).toBe("");
      await setup.click("#key-submit");
      await vaultAdded(setup);
      expect(await heading(setup)).toBe("Vault added");
      expect(await text(setup)).toContain("vault.sqlite was added to this browser, with its Secret Key.");
      expect(
        await until(
          () => setup.evaluate<string>("chrome.action.getTitle({})"),
          (title) => title === "Obsidian (locked)",
        ),
      ).toBe("Obsidian (locked)");
      await setup.close();
    });

    test("the popup migrates a retained Secret Key and unlocks with the master password alone", async () => {
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#remove-key");
      await settings.evaluate(`
        (async () => {
          await chrome.storage.local.set({secretKey: ${JSON.stringify(secretKey)}, secretKeyKept: 1000});
          const db = await new Promise((resolve, reject) => {
            const request = indexedDB.open("obsidian", 1);
            request.onsuccess = () => resolve(request.result);
            request.onerror = () => reject(request.error);
          });
          try {
            await new Promise((resolve, reject) => {
              const tx = db.transaction("store", "readwrite");
              tx.objectStore("store").delete("secretKey");
              tx.oncomplete = () => resolve();
              tx.onabort = () => reject(tx.error);
            });
          } finally {
            db.close();
          }
        })()
      `);
      await settings.close();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      expect(await heading(popup)).toBe("Obsidian is locked");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      expect(await text(popup)).toContain(BANK.title);
      expect(await popup.evaluate("chrome.storage.local.get(['secretKey', 'secretKeyKept'])")).toEqual({});
      await popup.close();
    });

    test("a refused unlock blames neither secret and offers the key again", async () => {
      const lock = await driver.extension("popup.html");
      await lock.waitForSelector("button[aria-label=Lock]");
      await lock.click("button[aria-label=Lock]");
      await lock.waitForSelector("#pw");
      await lock.close();

      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", "the wrong master password");
      await popup.press("Enter");
      await popup.waitForSelector(".field__error:not([hidden])");
      const shown = await popup.evaluate<string>("document.querySelector('.field__error').textContent");
      expect(shown).toBe(
        "That did not unlock this vault. The master password or the Secret Key kept in this browser is wrong. Obsidian cannot tell which.",
      );
      expect(shown).not.toContain("That password did not unlock this vault.");
      await popup.waitForSelector(".popup__locked .btn--quiet:not([hidden])");
      expect(await text(popup)).toContain("Enter the Secret Key again");
      expect(await popup.evaluate<string>("document.activeElement.ariaDescribedByElements[0].textContent")).toBe(shown);
      await popup.press("Backspace");
      expect(await text(popup)).not.toContain(shown);
      expect(await text(popup)).not.toContain("Enter the Secret Key again");
      await popup.close();
    });

    test("settings says the key is kept, and removing it locks and leaves the vault", async () => {
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#remove-key");
      const kept = await text(settings);
      expect(kept).toContain("next to the vault. It is not synced and not part of a saved copy.");
      expect(kept).toContain("your master password alone unlocks the vault in this browser");
      expect(kept).not.toContain(groups());

      await settings.click("#remove-key");
      await settings.waitForSelector("dialog[open]");
      expect(await settings.evaluate<string>("document.querySelector('dialog[open]').textContent")).toContain("Obsidian locks now.");
      await clickText(settings, "dialog[open] button", "Remove the key");
      await settings.waitForSelector("#enter-key");
      const gone = await text(settings);
      expect(gone).toContain("Not in this browser. The vault cannot be unlocked here until you enter it.");
      expect(gone).toContain("It cannot be unlocked until this browser has the Secret Key for its vault.");
      expect(await settings.evaluate<boolean>("Boolean(document.getElementById('remove'))")).toBe(true);
      await settings.evaluate(`chrome.storage.local.set({secretKey: ${JSON.stringify(secretKey)}})`);
      await settings.close();
    });

    test("without the key the popup asks for no password and the setup page takes it again", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("h1");
      expect(await heading(popup)).toBe("This vault needs its Secret Key");
      expect(await popup.evaluate<number>("document.querySelectorAll('#pw').length")).toBe(0);
      expect(await text(popup)).toContain("this browser does not have the key");
      await popup.close();

      const setup = await driver.extension("setup.html?step=key");
      await setup.waitForSelector("#secret-key");
      expect(await text(setup)).toContain("this browser does not have the key");
      expect(await text(setup)).toContain("Save the Secret Key");
      await setKey(setup, groups());
      await setup.click("#key-submit");
      await vaultAdded(setup);
      expect(await heading(setup)).toBe("Secret Key saved");
      await setup.close();

      const again = await driver.extension("popup.html");
      await again.waitForSelector("#pw");
      await again.typeInto("#pw", PASSWORD);
      await again.press("Enter");
      await again.waitForSelector(".popup-row", 20000);
      await again.close();
    });

    test("removing the vault removes the Secret Key with it", async () => {
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#remove");
      expect(await text(settings)).toContain("Added ");
      expect(await storedPreference<unknown>(settings, "vaultAdded")).toBeNumber();
      expect(await settings.evaluate<boolean>(`chrome.storage.local.get("vaultAdded").then((held) => "vaultAdded" in held)`)).toBe(false);
      await settings.click("#remove");
      await settings.waitForSelector("dialog[open]");
      expect(await settings.evaluate<string>("document.querySelector('dialog[open]').textContent")).toContain(
        "with the Secret Key kept beside it",
      );
      await clickText(settings, "dialog[open] button", "Remove the vault");
      await settings.waitForSelector("a[href='setup.html']");
      expect(await settings.evaluate<number>("document.querySelectorAll('#remove-key, #enter-key').length")).toBe(0);
      expect(
        await settings.evaluate<number>(
          "chrome.storage.local.get(['secretKey', 'secretKeyKept']).then((held) => Object.keys(held).length)",
        ),
      ).toBe(0);
      expect(await storedPreference<unknown>(settings, "vaultAdded")).toBeNull();
      await settings.close();

      const setup: Tab = await driver.extension("setup.html?step=key");
      await setup.waitForSelector("#choose");
      expect(await heading(setup)).toBe("Add your vault to this browser");
      await setup.close();
    });
  });
}
