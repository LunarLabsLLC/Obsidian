import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, pressPrompt, scratch, type Tab, until, vaultAdded } from "./browsers.ts";
import { MAIL, PASSWORD, vaultBytes } from "./fixture.ts";
import { serve } from "./server.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const server = serve();
const url = (host: string, path: string) => `http://${host}:${server.port}${path}`;
const TYPED = "e2e-Timing-pw-23!not-real";

afterAll(() => {
  server.stop(true);
});

const frames = (page: Tab) => page.evaluate<number>("document.querySelectorAll('obsidian-prompt').length");
const title = (prompt: Frame) => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''");

for (const name of browsers) {
  describe(`saved prompt timing (${name})`, () => {
    let driver: Driver;

    async function signIn(host: string, username: string, password: string): Promise<{ page: Tab; prompt: Frame }> {
      const page = await driver.open(url(host, "/login"));
      await page.typeInto("#u", username);
      await page.typeInto("#p", password);
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#title");
      await sleep(600);
      return { page, prompt };
    }

    async function popupOn(page: Tab): Promise<Tab> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("[role=searchbox]");
      await page.front();
      await popup.typeInto("[role=searchbox]", "x");
      await popup.press("Backspace");
      await until(
        () => popup.evaluate<string>("document.querySelector('.group-head .ident, .empty .ident')?.textContent ?? ''"),
        (site) => site !== "",
      );
      return popup;
    }

    const banner = (popup: Tab) => popup.evaluate<string>("document.querySelector('.popup__notice')?.textContent ?? ''");

    beforeAll(async () => {
      const dir = scratch(`prompt-timing-${name}`);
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

    test("#58: the save prompt leaves keyboard focus visible and returns it on Escape", async () => {
      const page = await driver.open(url("new.example", "/stay"));
      await page.resize(360, 620);
      await page.typeInto("#u", "sam@new.example");
      await page.typeInto("#p", TYPED);
      await page.press("Enter");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#title");
      expect(await title(prompt)).toBe("Save this login?");
      const visibleFocus = () =>
        page.evaluate<string>(`(() => {
          const el = document.activeElement;
          const { x, y, width, height } = el.getBoundingClientRect();
          const hit = document.elementFromPoint(x + width / 2, y + height / 2);
          return document.hasFocus() && el.matches(":focus-visible") && hit === el ? el.id : "";
        })()`);
      expect(await visibleFocus()).toBe("p");
      await page.press("Tab");
      await page.press("Tab");
      expect(await visibleFocus()).toBe("go");
      await page.press("Tab");
      await prompt.waitForSelector('[aria-label="More options"]:focus-visible');
      await until(
        () =>
          prompt.evaluate<boolean>(`(() => {
            const button = document.querySelector('[aria-label="More options"]');
            const tip = getComputedStyle(button.closest("[data-tip]"), "::after");
            return tip.display !== "none" && tip.visibility === "visible";
          })()`),
        (visible) => visible,
      );
      await page.press("Escape");
      await prompt.waitForSelector('[data-tip][data-dismissed] [aria-label="More options"]:focus-visible');
      expect(await frames(page)).toBe(1);
      await page.press("Escape");
      expect(await until(visibleFocus, (id) => id === "go")).toBe("go");
      expect(await frames(page)).toBe(0);
      await page.close();
    }, 60000);

    test("#194: Saved closes eight seconds after the press, is not shown again, and the popup keeps Undo", async () => {
      const { page, prompt } = await signIn("new.example", "nina@new.example", TYPED);
      await pressPrompt(prompt, "button[type=submit]");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      expect(await frames(page)).toBe(1);
      await sleep(5000);
      expect(await frames(page)).toBe(1);
      expect(
        await until(
          () => frames(page),
          (count) => count === 0,
          8000,
        ),
      ).toBe(0);

      await page.goto(url("new.example", "/login"));
      await page.waitForSelector("#u");
      await sleep(1000);
      expect(await frames(page)).toBe(0);

      const popup = await popupOn(page);
      expect(await banner(popup)).toContain("Saved the login for new.example to Personal.");
      await popup.evaluate(`[...document.querySelectorAll(".popup__notice button")].find((el) => el.textContent === "Undo").click()`);
      await until(
        () => banner(popup),
        (text) => text === "",
      );
      await popup.close();
      await page.close();
    }, 90000);

    test("#194: a key inside Saved starts the eight seconds again", async () => {
      const { page, prompt } = await signIn("new.example", "nina@new.example", `${TYPED}-again`);
      await pressPrompt(prompt, "button[type=submit]");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      for (let press = 0; press < 5; press++) {
        await sleep(2000);
        expect(await prompt.evaluate<boolean>(`document.hasFocus() && document.activeElement.id === "title"`)).toBe(true);
        await page.press("ArrowDown");
      }
      expect(await frames(page)).toBe(1);
      expect(
        await until(
          () => frames(page),
          (count) => count === 0,
          12000,
        ),
      ).toBe(0);

      const popup = await popupOn(page);
      await popup.evaluate(`[...document.querySelectorAll(".popup__notice button")].find((el) => el.textContent === "Undo").click()`);
      await until(
        () => banner(popup),
        (text) => text === "",
      );
      await popup.close();
      await page.close();
    }, 90000);

    async function expectClosed(page: Tab, timeout: number): Promise<void> {
      expect(
        await until(
          () => frames(page),
          (count) => count === 0,
          timeout,
        ),
      ).toBe(0);
    }

    async function undoFromPopup(page: Tab, message: string): Promise<void> {
      const popup = await popupOn(page);
      expect(await banner(popup)).toContain(message);
      await popup.click(".popup__notice button");
      expect(
        await until(
          () => banner(popup),
          (text) => text === "",
        ),
      ).toBe("");
      await popup.close();
    }

    async function saveAndFocusUndo(page: Tab, prompt: Frame): Promise<void> {
      await pressPrompt(prompt, "button[type=submit]");
      await prompt.waitForSelector("#title:focus");
      expect(await title(prompt)).toBe("Saved");
      await page.press("Tab");
      await prompt.waitForSelector("[aria-label=Dismiss]:focus-visible");
      if (await prompt.evaluate<boolean>('!!document.querySelector(".link-btn")')) await page.press("Tab");
      await page.press("Tab");
      await prompt.waitForSelector(".inpage__actions button:first-child:focus-visible");
    }

    test("#58: Undo stays focused past eight seconds and Enter removes the saved login", async () => {
      const { page, prompt } = await signIn("save.example", "sam@save.example", TYPED);
      await saveAndFocusUndo(page, prompt);
      await sleep(9500);
      expect(await frames(page)).toBe(1);
      expect(
        await prompt.evaluate<boolean>('document.hasFocus() && document.querySelector("button:focus-visible")?.textContent === "Undo"'),
      ).toBe(true);
      expect(await prompt.evaluate<string>("document.body.innerText")).toContain("Open Obsidian from the toolbar in this tab.");
      await page.press("Enter");
      await expectClosed(page, 5000);
      await page.close();
      const again = await signIn("save.example", "sam@save.example", TYPED);
      expect(await title(again.prompt)).toBe("Save this login?");
      await again.page.close();
    }, 60000);

    test("#58: leaving a focused update action restarts the short close timer", async () => {
      const { page, prompt } = await signIn("mail.example", MAIL.username, TYPED);
      expect(await title(prompt)).toBe("Update saved password?");
      await saveAndFocusUndo(page, prompt);
      await sleep(9500);
      expect(await frames(page)).toBe(1);
      await page.click("#welcome");
      expect(await prompt.evaluate<boolean>("document.hasFocus()")).toBe(false);
      await sleep(5000);
      expect(await frames(page)).toBe(1);
      await expectClosed(page, 7000);
      await undoFromPopup(page, `Password updated in ${MAIL.title}.`);
      await page.close();
    }, 60000);

    for (const action of ["Close", "Dismiss"]) {
      test(`#194: ${action} on Saved closes the frame and leaves the popup notice`, async () => {
        const { page, prompt } = await signIn("save.example", "sam@save.example", TYPED);
        await saveAndFocusUndo(page, prompt);
        if (action === "Dismiss") await prompt.click("button[aria-label=Dismiss]");
        else {
          await page.press("Tab");
          await prompt.waitForSelector(".inpage__actions button:last-child:focus-visible");
          await page.press("Enter");
        }
        await expectClosed(page, 5000);
        await undoFromPopup(page, "Saved the login for save.example to Personal.");
        await page.close();
      }, 90000);
    }

    test("#194: an update closes the same way and the popup says the password was updated", async () => {
      const { page, prompt } = await signIn("mail.example", MAIL.username, TYPED);
      expect(await title(prompt)).toBe("Update saved password?");
      await pressPrompt(prompt, "button[type=submit]");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      expect(
        await until(
          () => frames(page),
          (count) => count === 0,
          12000,
        ),
      ).toBe(0);
      const popup = await popupOn(page);
      expect(await banner(popup)).toContain(`Password updated in ${MAIL.title}.`);
      await popup.evaluate(`[...document.querySelectorAll(".popup__notice button")].find((el) => el.textContent === "Undo").click()`);
      await until(
        () => banner(popup),
        (text) => text === "",
      );
      await popup.close();
      await page.close();
    }, 90000);

    test("#194: a prompt nobody touched stays while the login is held", async () => {
      const { page } = await signIn("new.example", "nina@new.example", `${TYPED}-untouched`);
      await sleep(10000);
      expect(await frames(page)).toBe(1);
      const prompt = await page.frame("save-prompt.html");
      expect(await title(prompt)).toBe("Save this login?");
      await page.close();
    }, 90000);

    test("#58: same-site navigation restores Saved without carrying over action focus", async () => {
      const { page, prompt } = await signIn("save.example", "sam@save.example", TYPED);
      await saveAndFocusUndo(page, prompt);
      await page.goto(url("save.example", "/login"));
      await page.waitForSelector("#u");
      const restored = await page.frame("save-prompt.html");
      await restored.waitForSelector("#title");
      expect(await title(restored)).toBe("Saved");
      await expectClosed(page, 12000);
      await page.close();
    }, 60000);

    test("#58: locking removes a focused prompt", async () => {
      const { page, prompt } = await signIn("new.example", "nina@new.example", TYPED);
      await saveAndFocusUndo(page, prompt);
      const popup = await popupOn(page);
      await popup.click("button[aria-label=Lock]");
      await popup.waitForSelector("#pw");
      await expectClosed(page, 5000);
      await popup.close();
      await page.close();
    }, 60000);
  });
}
