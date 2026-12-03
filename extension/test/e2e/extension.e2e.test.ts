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

const title = (tab: Frame) => tab.evaluate<string>("document.getElementById('title')?.textContent ?? ''");
const tooltip = (tab: Frame) => tab.evaluate<string>("chrome.action.getTitle({})");
const clickText = (tab: Frame, selector: string, text: string) =>
  tab.evaluate<void>(
    `[...document.querySelectorAll(${JSON.stringify(selector)})].find((el) => el.textContent.includes(${JSON.stringify(text)})).click()`,
  );

async function submitLogin(host: string, username: string, password: string): Promise<{ page: Tab; prompt: Frame }> {
  const page = await driver().open(url(host, "/login"));
  await page.typeInto("#u", username);
  await page.typeInto("#p", password);
  await page.click("#go");
  await page.waitForSelector("#welcome");
  const prompt = await page.frame("save-prompt.html");
  await prompt.waitForSelector("#title");
  return { page, prompt };
}

async function unlock(): Promise<void> {
  const popup = await driver().extension("popup.html");
  await popup.waitForSelector("#pw");
  await popup.typeInto("#pw", PASSWORD);
  await popup.press("Enter");
  await popup.waitForSelector(".popup-row", 20000);
  await popup.close();
}

async function lockNow(): Promise<void> {
  const popup = await driver().extension("popup.html");
  await popup.waitForSelector("button[aria-label=Lock]");
  await popup.click("button[aria-label=Lock]");
  await popup.waitForSelector("#pw");
  await popup.close();
}

let current: Driver | undefined;
const driver = () => current as Driver;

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
      current = driver;
    }, 60000);

    afterAll(async () => {
      await driver?.close();
    });

    test("a new install has no vault, refuses a non-vault file and opens a vault file", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("h1");
      expect(await popup.evaluate<string>("document.querySelector('h1').textContent")).toBe("No vault in this browser");
      expect(await popup.evaluate<string>("document.body.innerText")).toContain("cannot create a vault");
      expect(await tooltip(popup)).toBe("Obsidian (no vault)");
      await popup.close();
      const setup = await driver.extension("setup.html");
      await setup.waitForSelector("#choose");
      await setup.upload("#file", join(dir, "not-a-vault.txt"));
      await setup.waitForSelector("#file-error");
      expect(await setup.evaluate<string>("document.getElementById('file-error').textContent")).toContain(
        "not-a-vault.txt is not an Obsidian vault file",
      );
      await setup.upload("#file", join(dir, "vault.obsidian"));
      await setup.waitForSelector(".status--success");
      expect(await setup.evaluate<string>("document.querySelector('h1').textContent")).toBe("Vault added");
      expect(
        await until(
          () => tooltip(setup),
          (text) => text === "Obsidian (locked)",
        ),
      ).toBe("Obsidian (locked)");
      await setup.close();
      const again = await driver.extension("setup.html");
      await again.waitForSelector(".status--neutral");
      expect(await again.evaluate<string>("document.body.innerText")).toContain("This browser already has a vault.");
      await again.close();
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
      expect(await tooltip(popup)).toBe("Obsidian (unlocked)");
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

    test("a filled login is listed under Recently used", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#g-Recently-used");
      const recent = await popup.evaluate<string[]>(
        "[...document.querySelectorAll('[aria-labelledby=g-Recently-used] .row__title')].map((el) => el.textContent)",
      );
      expect(recent).toEqual([BANK.title]);
      const all = await popup.evaluate<string[]>(
        "[...document.querySelectorAll('[aria-labelledby=g-All-items] .row__title')].map((el) => el.textContent)",
      );
      expect(all).not.toContain(BANK.title);
      await popup.close();
    });

    test("fill on this exact address only keeps a login off its other addresses", async () => {
      const setExact = async (on: boolean) => {
        const popup = await driver.extension("popup.html");
        await popup.waitForSelector(".popup-row");
        await clickText(popup, ".popup-row .row", BANK.title);
        await popup.waitForSelector("#exact");
        if ((await popup.evaluate<boolean>("document.getElementById('exact').checked")) !== on) await popup.click("#exact");
        await until(
          () => popup.evaluate<string>("document.getElementById('exact-desc').textContent"),
          (text) => text === (on ? "Fills on bank.example only." : "Fills on any address at bank.example."),
        );
        expect(await popup.evaluate<boolean>("document.getElementById('exact').checked")).toBe(on);
        await popup.close();
      };
      await setExact(true);
      const other = await driver.open(url("login.bank.example", "/login"));
      expect(await (await openInlineMenu(other, "#u")).evaluate<string>("document.body.innerText")).not.toContain(BANK.title);
      await other.close();
      const same = await driver.open(url("bank.example", "/login"));
      expect(await (await openInlineMenu(same, "#u")).evaluate<string>("document.body.innerText")).toContain(BANK.title);
      await same.close();
      await setExact(false);
    });

    test("a new login made in the popup is saved, and Undo removes it", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await clickText(popup, ".popup__foot .btn", "New login");
      await popup.waitForSelector("#new-name");
      await popup.typeInto("#new-name", "Popup Login");
      await popup.click("button[type=submit]");
      await popup.waitForSelector("#new-password-error:not([hidden])");
      await popup.typeInto("#new-username", "pat@popup.example");
      await clickText(popup, ".input-box .btn", "Generate");
      await until(
        () => popup.evaluate<number>("document.getElementById('new-password').value.length"),
        (length) => length === 20,
      );
      await popup.typeInto("#new-url", "http://popup.example/login");
      await popup.click("button[type=submit]");
      await popup.waitForSelector(".popup__notice");
      expect(await popup.evaluate<string>("document.querySelector('.popup__notice').textContent")).toBe(
        "Saved the login for popup.example to Personal. Undo",
      );
      expect(await popup.evaluate<string>("document.body.innerText")).toContain("Popup Login");
      await popup.click(".popup__notice .link-btn");
      await until(
        () => popup.evaluate<string>("document.body.innerText"),
        (text) => !text.includes("Popup Login"),
      );
      expect(await popup.evaluate<number>("document.querySelectorAll('.popup__notice').length")).toBe(0);
      await clickText(popup, ".popup__foot .btn", "New login");
      await popup.waitForSelector("#new-name");
      await popup.typeInto("#new-name", "Half typed");
      await popup.click(".popup__actions .btn");
      await popup.waitForSelector("dialog[open]");
      await clickText(popup, "dialog .btn", "Discard");
      await popup.waitForSelector(".popup-row");
      expect(await popup.evaluate<string>("document.body.innerText")).not.toContain("Half typed");
      await popup.close();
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

    test("never asking on a site stops its prompts, with Undo in the prompt and Ask again in Settings", async () => {
      const first = await submitLogin("bank-example.test", "quinn@bank-example.test", "e2e-Never-pw-7!");
      expect(await title(first.prompt)).toBe("Save this login?");
      await first.prompt.evaluate("document.querySelector('[aria-label=\"More options\"]').click()");
      await first.prompt.waitForSelector(".menu__item");
      expect(await first.prompt.evaluate<string>("document.querySelector('.menu__item').textContent")).toContain(
        "Never ask on bank-example.test",
      );
      await first.prompt.evaluate("document.querySelector('.menu__item').click()");
      await until(
        () => title(first.prompt),
        (text) => text === "Not asking on this site",
      );
      await clickText(first.prompt, ".inpage__actions .btn", "Undo");
      await until(
        () => title(first.prompt),
        (text) => text === "Save this login?",
      );
      await first.prompt.evaluate("document.querySelector('[aria-label=\"More options\"]').click()");
      await first.prompt.waitForSelector(".menu__item");
      await first.prompt.evaluate("document.querySelector('.menu__item').click()");
      await until(
        () => title(first.prompt),
        (text) => text === "Not asking on this site",
      );
      await first.page.close();

      const page = await driver.open(url("bank-example.test", "/login"));
      await page.typeInto("#u", "quinn@bank-example.test");
      await page.typeInto("#p", "e2e-Never-pw-7!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      await sleep(1500);
      expect(
        await page.frame("save-prompt.html", 500).then(
          () => true,
          () => false,
        ),
      ).toBe(false);
      await page.close();

      const settings = await driver.extension("settings.html");
      await settings.waitForSelector(".ext-sites li");
      expect(await settings.evaluate<string[]>("[...document.querySelectorAll('.ext-sites .ident')].map((el) => el.textContent)")).toEqual([
        "bank-example.test",
      ]);
      await settings.click(".ext-sites button");
      await settings.waitForSelector(".ext-sites__note");
      expect(await settings.evaluate<string>("document.querySelector('.ext-sites__note').textContent")).toContain("No sites.");
      await settings.close();
    });

    test("settings change while unlocked and are kept", async () => {
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#lock:not([disabled])");
      expect(await settings.evaluate<string>("document.getElementById('lock').value")).toBe("15");
      expect(await settings.evaluate<string>("document.getElementById('clear').value")).toBe("30");
      await settings.evaluate(
        "(() => { const el = document.getElementById('clear'); el.value = 'never'; el.dispatchEvent(new Event('change')); })()",
      );
      await sleep(300);
      await settings.close();
      const again = await driver.extension("settings.html");
      await again.waitForSelector("#clear");
      expect(await again.evaluate<string>("document.getElementById('clear').value")).toBe("never");
      await again.evaluate(
        "(() => { const el = document.getElementById('clear'); el.value = '30'; el.dispatchEvent(new Event('change')); })()",
      );
      await sleep(300);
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

    test("unlock saves a waiting new login, and leaves a changed password to the update prompt", async () => {
      const fresh = await submitLogin("bank.example", "carol@bank.example", "e2e-Waiting-pw-8!");
      expect(await title(fresh.prompt)).toBe("Unlock to save this login");
      await unlock();
      expect(
        await until(
          () => title(fresh.prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      await fresh.page.close();

      await lockNow();
      const changed = await submitLogin("mail.example", MAIL.username, "e2e-Mail-waiting-9!");
      expect(await title(changed.prompt)).toBe("Unlock to save this login");
      await unlock();
      expect(
        await until(
          () => title(changed.prompt),
          (text) => text === "Update saved password?",
        ),
      ).toBe("Update saved password?");
      await changed.page.close();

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

    test("settings are read-only while locked, and removing the vault clears it", async () => {
      await lockNow();
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#lock");
      expect(await settings.evaluate<boolean>("document.getElementById('lock').disabled")).toBe(true);
      expect(await settings.evaluate<boolean>("document.getElementById('offer').disabled")).toBe(true);
      expect(await settings.evaluate<string>("document.querySelector('.ext-sites__note').textContent")).toContain(
        "Unlock Obsidian to see or change them.",
      );
      await settings.click("#remove");
      await settings.waitForSelector("dialog[open]");
      await clickText(settings, "dialog .btn", "Remove the vault");
      await until(
        () => settings.evaluate<string>("document.body.innerText"),
        (text) => text.includes("No vault in this browser"),
      );
      expect(
        await until(
          () => tooltip(settings),
          (text) => text === "Obsidian (no vault)",
        ),
      ).toBe("Obsidian (no vault)");
      await settings.close();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("h1");
      expect(await popup.evaluate<string>("document.querySelector('h1').textContent")).toBe("No vault in this browser");
      await popup.close();
    });
  });
}
