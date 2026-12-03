import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { BANK, CANARY, MAIL, PASSWORD, vaultBytes } from "./fixture.ts";
import { serve } from "./server.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const server = serve();
const url = (host: string, path: string) => `http://${host}:${server.port}${path}`;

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
  tab.evaluate<{ u: string; p: string }>(
    `({ u: document.getElementById("u")?.value ?? "", p: document.getElementById("p")?.value ?? "" })`,
  );

async function rect(tab: Frame, selector: string) {
  return tab.evaluate<{ x: number; y: number; right: number; top: number; height: number }>(
    `(() => { const r = document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect(); return { x: r.x + 4, y: r.y + r.height / 2, right: r.right, top: r.top, height: r.height }; })()`,
  );
}

async function openInlineMenu(tab: Tab, selector: string): Promise<Frame> {
  const field = await rect(tab, selector);
  await tab.mouseClick(field.x, field.y);
  await until(
    () => tab.evaluate<number>("document.querySelectorAll('obsidian-marker').length"),
    (count) => count > 0,
  );
  await tab.mouseClick(field.right - 20, field.top + field.height / 2);
  const menu = await tab.frame("inline-menu.html");
  await menu.waitForSelector("main > *");
  return menu;
}

for (const name of browsers) {
  describe(name, () => {
    let driver: Driver;
    let dir: string;

    beforeAll(async () => {
      dir = scratch(name);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes());
      writeFileSync(join(dir, "not-a-vault.txt"), "hello");
      driver = name === "chromium" ? await chromiumDriver(dir, join(dist, "chromium")) : await firefoxDriver(dir, join(dist, "firefox"));
    }, 60000);

    afterAll(async () => {
      await driver?.close();
    });

    test("a new install has no vault, refuses a non-vault file and opens a vault file", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("h1");
      expect(await popup.evaluate<string>("document.querySelector('h1').textContent")).toBe("No vault in this browser");
      await popup.close();
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#file");
      await setup.upload("#file", join(dir, "not-a-vault.txt"));
      await setup.waitForSelector(".status--danger");
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await setup.waitForSelector(".status--success");
      await setup.close();
    });

    test("locked: the popup asks for the master password and the inline menu offers no logins", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      expect(await popup.evaluate<string>("document.querySelector('h1').textContent")).toBe("Obsidian is locked");
      await popup.typeInto("#pw", "the wrong master password");
      await popup.press("Enter");
      await popup.waitForSelector(".field__error:not([hidden])");
      await popup.close();

      const page = await driver.open(url("bank.example", "/login"));
      const menu = await openInlineMenu(page, "#u");
      const text = await menu.evaluate<string>("document.body.innerText");
      expect(text).toContain("Obsidian is locked.");
      expect(text).not.toContain(BANK.title);
      expect(await values(page)).toEqual({ u: "", p: "" });
      await page.close();
    });

    test("unlock in the popup lists the logins and the generator works", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      const titles = await popup.evaluate<string[]>("[...document.querySelectorAll('.row__title')].map((el) => el.textContent)");
      expect(titles).toEqual(expect.arrayContaining([BANK.title, MAIL.title, "Private note"]));
      await popup.typeInto("input[role=searchbox]", "mail");
      await until(
        () => popup.evaluate<number>("document.querySelectorAll('.popup-row').length"),
        (count) => count === 1,
      );
      await popup.click(".popup__foot .btn");
      await popup.waitForSelector(".generator__value span");
      const generated = await popup.evaluate<string>("document.querySelector('.generator__value').textContent");
      expect(generated.length).toBe(20);
      expect(await popup.evaluate<string>("document.querySelector('.strength').textContent")).toBe("Strong");
      await popup.close();
    });

    test("nothing is filled on page load; the inline menu fills only after a click", async () => {
      const page = await driver.open(url("bank.example", "/login"));
      await sleep(1500);
      expect(await values(page)).toEqual({ u: "", p: "" });
      expect(await page.evaluate<number>("document.querySelectorAll('obsidian-menu').length")).toBe(0);
      const menu = await openInlineMenu(page, "#u");
      const text = await menu.evaluate<string>("document.body.innerText");
      expect(text).toContain(BANK.title);
      expect(text).not.toContain(MAIL.title);
      expect(await values(page)).toEqual({ u: "", p: "" });
      await menu.click(".row");
      const filled = await until(
        () => values(page),
        (value) => value.p !== "",
      );
      expect(filled).toEqual({ u: BANK.username, p: BANK.password });
      expect(await page.evaluate<number>("document.querySelectorAll('obsidian-menu').length")).toBe(0);
      await page.close();
    });

    test("a subdomain of the same site gets the login; lookalike domains do not", async () => {
      const same = await driver.open(url("login.bank.example", "/login"));
      const sameMenu = await openInlineMenu(same, "#u");
      expect(await sameMenu.evaluate<string>("document.body.innerText")).toContain(BANK.title);
      await same.close();
      for (const host of ["bank.example.evil.test", "bank-example.test"]) {
        const page = await driver.open(url(host, "/login"));
        const menu = await openInlineMenu(page, "#u");
        const text = await menu.evaluate<string>("document.body.innerText");
        expect(text).toContain("No saved login for");
        expect(text).not.toContain(BANK.title);
        expect(text).not.toContain(BANK.username);
        await page.close();
      }
    });

    test("a cross-site iframe gets no marker, no menu and no fill", async () => {
      const page = await driver.open(url("evil.test", `/frame?src=${encodeURIComponent(url("bank.example", "/login"))}`));
      const child = await page.frame(`bank.example:${server.port}/login`);
      await child.waitForSelector("#u");
      const box = await rect(page, "#child");
      const field = await rect(child, "#u");
      await page.mouseClick(box.x - 4 + field.x, box.top + field.y);
      await sleep(1000);
      expect(await child.evaluate<number>("document.querySelectorAll('obsidian-marker, obsidian-menu').length")).toBe(0);
      await page.press("ArrowDown");
      await sleep(800);
      expect(
        await page.frame("inline-menu.html", 500).then(
          () => true,
          () => false,
        ),
      ).toBe(false);
      expect(await values(child)).toEqual({ u: "", p: "" });
      await page.close();
    });

    test("a hostile page cannot read vault data", async () => {
      const page = await driver.open(url("evil.test", `/hostile?src=${encodeURIComponent(url("bank.example", "/login"))}`));
      await page.waitForSelector("#u");
      const menu = await openInlineMenu(page, "#u");
      expect(await menu.evaluate<string>("document.body.innerText")).toContain("No saved login for");
      await page.typeInto("#p", "typed-by-the-person");
      await sleep(1500);
      const captured = await page.evaluate<string[]>("window.captured");
      const text = captured.join("\n");
      expect(captured.length).toBeGreaterThan(5);
      for (const secret of [
        BANK.password,
        BANK.username,
        BANK.title,
        BANK.totp,
        MAIL.password,
        MAIL.username,
        MAIL.title,
        CANARY,
        "Private note",
      ]) {
        expect({ secret, leaked: text.includes(secret) }).toEqual({ secret, leaked: false });
      }
      expect(text).not.toContain("inline-menu.html#");
      expect(await values(page)).toEqual({ u: "", p: "typed-by-the-person" });
      await page.close();
    });

    test("a new-password field offers a generated password and fills both fields", async () => {
      const page = await driver.open(url("new.example", "/signup"));
      const menu = await openInlineMenu(page, "#p");
      await menu.waitForSelector(".well .secret span");
      const generated = await menu.evaluate<string>("document.querySelector('.well .secret').textContent");
      expect(generated.length).toBe(20);
      await menu.click(".btn--primary");
      const filled = await until(
        () =>
          page.evaluate<{ p: string; p2: string }>(`({ p: document.getElementById("p").value, p2: document.getElementById("p2").value })`),
        (value) => value.p !== "",
      );
      expect(filled).toEqual({ p: generated, p2: generated });
      await page.close();
    });

    test("submitting a new login offers to save it, and saving adds it", async () => {
      const page = await driver.open(url("new.example", "/login"));
      await page.typeInto("#u", "nina@new.example");
      await page.typeInto("#p", "e2e-New-pw-3!not-real");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#name");
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Save this login?");
      expect(await prompt.evaluate<string>("document.body.innerText")).not.toContain("e2e-New-pw-3!not-real");
      await prompt.click("button[type=submit]");
      await until(
        () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
        (title) => title === "Saved",
      );
      await page.close();

      const again = await driver.open(url("new.example", "/login"));
      const menu = await openInlineMenu(again, "#u");
      expect(await menu.evaluate<string>("document.body.innerText")).toContain("nina@new.example");
      await again.close();
    });

    test("submitting a changed password offers an update that replaces it", async () => {
      const page = await driver.open(url("mail.example", "/login"));
      await page.typeInto("#u", MAIL.username);
      await page.typeInto("#p", "e2e-Mail-changed-4!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("button[type=submit]");
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Update saved password?");
      await prompt.click("button[type=submit]");
      await until(
        () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
        (title) => title === "Saved",
      );
      await page.close();

      const again = await driver.open(url("mail.example", "/login"));
      const menu = await openInlineMenu(again, "#u");
      await menu.click(".row");
      expect(
        await until(
          () => values(again),
          (value) => value.p !== "",
        ),
      ).toEqual({ u: MAIL.username, p: "e2e-Mail-changed-4!" });
      await again.close();
    });

    test("the vault stays unlocked past the background idle timeout", async () => {
      await sleep(40000);
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      expect(await popup.evaluate<number>("document.querySelectorAll('#pw').length")).toBe(0);
      await popup.close();
    }, 70000);

    test("after locking, a submitted login waits for unlock and is never saved silently", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("button[aria-label=Lock]");
      await popup.click("button[aria-label=Lock]");
      await popup.waitForSelector("#pw");
      await popup.close();

      const page = await driver.open(url("bank.example", "/login"));
      await page.typeInto("#u", "someone@bank.example");
      await page.typeInto("#p", "e2e-Locked-pw-5!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("[role=timer]");
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Unlock to save this login");
      expect(await prompt.evaluate<string>("document.body.innerText")).not.toContain("e2e-Locked-pw-5!");
      await page.close();
    });
  });
}
