import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  chromiumDriver,
  type Driver,
  type Frame,
  filled,
  firefoxDriver,
  LONG_HOST,
  pickFills,
  pressPrompt,
  scratch,
  type Tab,
  until,
  vaultAdded,
} from "./browsers.ts";
import { BANK, CANARY, CROWD, MAIL, PASSWORD, SSO, TEAM, vaultBytes } from "./fixture.ts";
import { serve } from "./server.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const promptSettled = () => sleep(600);
const UNFILLED =
  "Obsidian could not fill on this page. The sign-in form may be in a part of the page that Obsidian does not fill. Copy the username and the password from the login instead.";
const server = serve();
const otherServer = serve();
const url = (host: string, path: string) => `http://${host}:${server.port}${path}`;
const otherUrl = (host: string, path: string) => `http://${host}:${otherServer.port}${path}`;

afterAll(() => {
  server.stop(true);
  otherServer.stop(true);
});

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
const loginRow = (prompt: Frame) =>
  prompt.evaluate<string[]>(
    "[...document.querySelectorAll('.inpage__body div.row :is(.row__title, .row__sub)')].map((el) => el.textContent)",
  );
const tooltip = (tab: Frame) => tab.evaluate<string>("chrome.action.getTitle({})");
const clickText = (tab: Frame, selector: string, text: string) =>
  tab.evaluate<void>(
    `[...document.querySelectorAll(${JSON.stringify(selector)})].find((el) => el.textContent.includes(${JSON.stringify(text)})).click()`,
  );
async function notNow(page: Tab, prompt: Frame): Promise<void> {
  try {
    await clickText(prompt, ".inpage__actions .btn", "Not now");
  } catch (error) {
    if ((await page.evaluate<number>("document.querySelectorAll('obsidian-prompt').length")) !== 0) throw error;
  }
}

async function submitLogin(host: string, username: string, password: string): Promise<{ page: Tab; prompt: Frame }> {
  const page = await driver().open(url(host, "/login"));
  await page.typeInto("#u", username);
  await page.typeInto("#p", password);
  await page.click("#go");
  await page.waitForSelector("#welcome");
  const prompt = await page.frame("save-prompt.html");
  await prompt.waitForSelector("#title");
  await promptSettled();
  return { page, prompt };
}

const setValue = (tab: Frame, selector: string, value: string) =>
  tab.evaluate<void>(
    `(() => { const el = document.querySelector(${JSON.stringify(selector)}); el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event("input", { bubbles: true })); })()`,
  );

async function popupOn(page: Tab): Promise<Tab> {
  const popup = await driver().extension("popup.html");
  await popup.waitForSelector(".popup-row");
  await page.front();
  await popup.typeInto("[role=searchbox]", "x");
  await popup.press("Backspace");
  await until(
    () => popup.evaluate<string>("document.querySelector('.group-head .ident, .empty .ident')?.textContent ?? ''"),
    (site) => site !== "",
  );
  return popup;
}

const copyFrom = (popup: Frame, title: string, action: string) =>
  popup.evaluate<{ line: string; fits: boolean; moved: number; note: string | null }>(
    `(async () => {
      navigator.clipboard.writeText = async () => undefined;
      const row = [...document.querySelectorAll(".popup-row")].find((el) => el.querySelector(".row__title").textContent === ${JSON.stringify(title)});
      const line = row.querySelector(".row__sub");
      const top = row.getBoundingClientRect().top;
      const flashed = new Promise((done) => new MutationObserver(done).observe(line, { attributes: true }));
      row.querySelector(${JSON.stringify(`[aria-label="${action}"]`)}).click();
      await flashed;
      return {
        line: line.textContent,
        fits: line.scrollWidth <= line.clientWidth,
        moved: row.getBoundingClientRect().top - top,
        note: document.querySelector("#copy-note > span")?.textContent ?? null,
      };
    })()`,
  );

async function unlock(page?: Tab): Promise<void> {
  const popup = await driver().extension("popup.html");
  await popup.waitForSelector("#pw");
  await page?.front();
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

const filledIn = (tab: Tab) => async () => (await values(tab)).p !== "";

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
  await until(
    () => menu.evaluate<boolean>(`!document.getElementById("menu").hasAttribute("data-settling")`),
    (ready) => ready,
  );
  return menu;
}

for (const name of browsers) {
  describe(name, () => {
    let driver: Driver;
    let dir: string;

    beforeAll(async () => {
      dir = scratch(name);
      writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
      writeFileSync(join(dir, "not-a-vault.txt"), "hello");
      driver = name === "chromium" ? await chromiumDriver(dir, join(dist, "chromium")) : await firefoxDriver(dir, join(dist, "firefox"));
      current = driver;
    }, 240000);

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
      await vaultAdded(setup);
      expect(await setup.evaluate<string>("document.querySelector('h1').textContent")).toBe("Vault added");
      expect(await setup.evaluate<string>("document.getElementById('own-offer').textContent.replace(/ +/g, ' ')")).toContain(
        driver.name === "firefox"
          ? 'Open about:preferences#passwordsAutofill in a new tab and clear "Ask to save passwords".'
          : 'open the password settings and turn off "Offer to save passwords and passkeys".',
      );
      expect(
        await setup.evaluate<string>(
          "(() => { const style = getComputedStyle(document.querySelector('.ext-page__icon')); return style.outlineStyle + ' ' + style.outlineWidth; })()",
        ),
      ).toBe("solid 1px");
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
      await popup.evaluate("document.querySelector('.field__error').setAttribute('data-first', '')");
      await popup.press("Enter");
      await popup.waitForSelector("#password-error[role=alert]:not([data-first])");
      expect(await popup.evaluate<string>("document.activeElement.ariaDescribedByElements[0].textContent")).toBe(
        "That password did not unlock this vault.",
      );
      await popup.press("Backspace");
      await popup.waitForSelector("#pw:focus:not([aria-invalid], [aria-describedby])");
      expect(await popup.evaluate<boolean>("document.getElementById('password-error').hidden")).toBe(true);
      await popup.close();

      const page = await driver.open(url("bank.example", "/login"));
      const menu = await openInlineMenu(page, "#u");
      const text = await menu.evaluate<string>("document.body.innerText");
      expect(text).toContain("Obsidian is locked.");
      expect(text).not.toContain(BANK.title);
      expect(await values(page)).toEqual({ u: "", p: "" });
      await page.close();
    });

    test("locked: a vault that needs no Secret Key still blames the password alone", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", "the wrong master password");
      await popup.click("button[type=submit]");
      await popup.waitForSelector(".field__error:not([hidden])");
      expect(await popup.evaluate<string>("document.querySelector('.field__error').textContent")).toBe(
        "That password did not unlock this vault.",
      );
      expect(await popup.evaluate<string>("document.body.innerText")).not.toContain("Secret Key");
      await popup.waitForSelector("#pw:focus[aria-invalid=true][aria-describedby=password-error]");
      await popup.close();
    });

    test("unlock in the popup lists the logins and the generator works", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup-row", 20000);
      expect(
        await until(
          () => tooltip(popup),
          (text) => text === "Obsidian (unlocked)",
        ),
      ).toBe("Obsidian (unlocked)");
      const titles = await popup.evaluate<string[]>("[...document.querySelectorAll('.row__title')].map((el) => el.textContent)");
      expect(titles).toEqual(expect.arrayContaining([BANK.title, MAIL.title, "Private note"]));
      await popup.typeInto("input[role=searchbox]", "mail");
      await until(
        () => popup.evaluate<number>("document.querySelectorAll('.popup-row').length"),
        (count) => count === 1,
      );
      await popup.click(".popup__foot .btn");
      await popup.waitForSelector(".generator__value.secret--masked");
      await popup.click("button[aria-label='Show generated password']");
      await popup.waitForSelector(".generator__value:not(.secret--masked) span");
      const generated = await popup.evaluate<string>("document.querySelector('.generator__value').textContent");
      expect(generated.length).toBe(20);
      expect(await popup.evaluate<string>("document.querySelector('.strength').textContent")).toBe("Strong");
      await popup.close();
    });

    test("a shown password uses the secret font with separate characters and copies exactly", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await clickText(popup, ".popup-row .row", BANK.title);
      await popup.waitForSelector("#field-password.secret--masked");
      await popup.click("button[aria-label='Show password']");
      await popup.waitForSelector("#field-password:not(.secret--masked) span");
      const shown = await popup.evaluate<{ text: string; family: string; features: string }>(
        `(async () => {
          await document.fonts.ready;
          const el = document.getElementById("field-password");
          const family = getComputedStyle(el).fontFamily.split(",")[0].replaceAll('"', "");
          const face = [...document.fonts].find((font) => font.status === "loaded" && font.family.replaceAll('"', "") === family);
          return { text: el.textContent, family, features: face?.featureSettings };
        })()`,
      );
      expect(shown).toEqual({ text: BANK.password, family: "JetBrains Mono", features: '"calt" 0' });
      const copied = await popup.evaluate<string>(
        `new Promise((done) => {
          navigator.clipboard.writeText = async (text) => done(text);
          document.querySelector("button[aria-label='Copy password']").click();
        })`,
      );
      expect(copied).toBe(BANK.password);
      await popup.close();
    });

    test("a lock cancels an unlock still reading the vault", async () => {
      await lockNow();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      const result = await popup.evaluate<{ result: string; close: boolean }>(
        `(async () => {
          const first = chrome.runtime.sendMessage({kind: "popup:unlock", password: ${JSON.stringify(PASSWORD)}});
          await chrome.runtime.sendMessage({kind: "popup:lock"});
          return first;
        })()`,
      );
      expect(result).toEqual({ result: "cancelled", close: false });
      expect(await popup.evaluate("chrome.runtime.sendMessage({kind: 'popup:list', query: '', vault: null})")).toEqual({
        locked: true,
      });
      await popup.close();
      await unlock();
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
      await pickFills(page, menu, ".row", filledIn(page), () => openInlineMenu(page, "#u"));
      expect(await values(page)).toEqual({ u: BANK.username, p: BANK.password });
      expect(await page.evaluate<number>("document.querySelectorAll('obsidian-menu').length")).toBe(0);
      await page.close();
    });

    test("#452: a field clicked while the extension is still busy gets its marker without a second click", async () => {
      const busy = await driver.extension("popup.html");
      await busy.waitForSelector(".popup-row");
      await busy.evaluate<void>(
        `void chrome.tabs.onUpdated.addListener(function stall(id, change) {
          if (!change.url?.endsWith("/login")) return;
          chrome.tabs.onUpdated.removeListener(stall);
          const end = Date.now() + 3000;
          while (Date.now() < end);
        })`,
      );
      const page = await driver.open(url("bank.example", "/login"));
      const field = await rect(page, "#u");
      await page.mouseClick(field.x, field.y);
      const markers = () => page.evaluate<number>("document.querySelectorAll('obsidian-marker').length");
      expect(await until(markers, (count) => count > 0)).toBe(1);
      await page.close();
      await busy.close();
    });

    test("filled and copied logins stay in Recently used across lock and unlock", async () => {
      const before = await driver.extension("popup.html");
      await before.waitForSelector("#g-Recently-used");
      expect((await copyFrom(before, MAIL.title, "Copy password")).line).toBe("Password copied for 30 s");
      expect((await copyFrom(before, BANK.title, "Copy one-time code")).line).toBe("Code copied for 30 s");
      await copyFrom(before, TEAM[0].title, "Copy username");
      await before.close();
      await lockNow();
      const locked = await driver.extension("popup.html");
      await locked.waitForSelector("#pw");
      expect(await locked.evaluate("chrome.runtime.sendMessage({ kind: 'popup:list', query: '', vault: null })")).toEqual({
        locked: true,
      });
      await locked.close();
      await unlock();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#g-Recently-used");
      const recent = await popup.evaluate<string[]>(
        "[...document.querySelectorAll('[aria-labelledby=g-Recently-used] .row__title')].map((el) => el.textContent)",
      );
      expect(recent).toEqual([BANK.title, MAIL.title]);
      const all = await popup.evaluate<string[]>(
        "[...document.querySelectorAll('[aria-labelledby=g-All-items] .row__title')].map((el) => el.textContent)",
      );
      expect(all).not.toContain(BANK.title);
      await popup.close();
    });

    test("a field at the bottom of the viewport gets its inline menu fully in view, and it fills", async () => {
      const page = await driver.open(url("bank.example", "/login"));
      await page.evaluate<void>(
        `(() => { const field = document.getElementById("u"); field.style.cssText = "position:fixed;left:40px;margin:0"; field.style.top = (innerHeight - 5 - field.offsetHeight) + "px"; })()`,
      );
      const menu = await openInlineMenu(page, "#u");
      const menuHeight = await menu.evaluate<number>("innerHeight");
      const inView = await page.evaluate<number>(
        `(() => { let rows = 0; for (let y = 0; y < innerHeight; y++) if (document.elementsFromPoint(60, y + 0.5).some((el) => el.localName === "obsidian-menu")) rows++; return rows; })()`,
      );
      expect(menuHeight).toBeGreaterThan(40);
      expect(inView).toBeGreaterThanOrEqual(menuHeight - 1);
      await pickFills(page, menu, ".row", filledIn(page), () => openInlineMenu(page, "#u"));
      expect(await values(page)).toEqual({ u: BANK.username, p: BANK.password });
      await page.close();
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
          (text) => text === (on ? `Fills on bank.example:${server.port} only.` : "Fills on any address at bank.example."),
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

    test("an exact address login on one port, the tab on another: the note names both ports", async () => {
      const setup = await driver.extension("popup.html");
      await setup.waitForSelector(".popup-row");
      await clickText(setup, ".popup-row .row", BANK.title);
      await setup.waitForSelector("#exact");
      if (!(await setup.evaluate<boolean>("document.getElementById('exact').checked"))) await setup.click("#exact");
      await setup.close();
      const page = await driver.open(otherUrl("bank.example", "/login"));
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await page.front();
      await clickText(popup, ".popup-row .row", BANK.title);
      await popup.waitForSelector(".banner");
      expect(await popup.evaluate<string>("document.querySelector('.banner').textContent")).toBe(
        `Set to fill on bank.example:${server.port} only. This tab is bank.example:${otherServer.port}, so fill is off here; copying still works.`,
      );
      expect(await popup.evaluate<string>("document.getElementById('exact-desc').textContent")).toBe(
        `Fills on bank.example:${server.port} only.`,
      );
      await popup.click("#exact");
      await popup.close();
      await page.close();
    });

    test("a new login made in the popup is saved, and Undo removes it", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await popup.click("button[aria-label='New login']");
      await popup.waitForSelector("#new-name");
      await popup.typeInto("#new-name", "Popup Login");
      await popup.click("button[type=submit]");
      await popup.waitForSelector("#new-password-error:not([hidden])");
      expect(await popup.evaluate<string>("document.getElementById('new-password').getAttribute('aria-describedby')")).toBe(
        "new-password-error",
      );
      await popup.typeInto("#new-username", "pat@popup.example");
      await clickText(popup, ".input-box .btn", "Generate");
      await until(
        () => popup.evaluate<number>("document.getElementById('new-password').value.length"),
        (length) => length === 20,
      );
      expect(await popup.evaluate("document.getElementById('new-password').getAttribute('aria-describedby')")).toBeNull();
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
      await popup.click("button[aria-label='New login']");
      await popup.waitForSelector("#new-name");
      await popup.typeInto("#new-name", "Half typed");
      await popup.click(".popup__actions .btn");
      await popup.waitForSelector("dialog[open]");
      await clickText(popup, "dialog .btn", "Discard");
      await popup.waitForSelector(".popup-row");
      expect(await popup.evaluate<string>("document.body.innerText")).not.toContain("Half typed");
      await popup.close();
    });

    test("a new login for an IP address is announced with the port it fills on", async () => {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await popup.click("button[aria-label='New login']");
      await popup.waitForSelector("#new-name");
      await popup.typeInto("#new-name", "Local Login");
      await popup.typeInto("#new-username", "pat@local.example");
      await clickText(popup, ".input-box .btn", "Generate");
      await until(
        () => popup.evaluate<number>("document.getElementById('new-password').value.length"),
        (length) => length === 20,
      );
      await setValue(popup, "#new-url", `http://127.0.0.1:${server.port}/login`);
      await popup.click("button[type=submit]");
      await popup.waitForSelector(".popup__notice");
      expect(await popup.evaluate<string>("document.querySelector('.popup__notice').textContent")).toBe(
        `Saved the login for 127.0.0.1:${server.port} to Personal. Undo`,
      );
      await popup.click(".popup__notice .link-btn");
      await until(
        () => popup.evaluate<string>("document.body.innerText"),
        (text) => !text.includes("Local Login"),
      );
      await popup.close();
    });

    test("a new login on an http page starts with that page's address, and the hint follows the field", async () => {
      const page = await driver.open(url("new.example", "/login"));
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await page.front();
      await popup.click("button[aria-label='New login']");
      await popup.waitForSelector("#new-url");
      const hint = () =>
        popup.evaluate<string>("(() => { const el = document.getElementById('new-url-hint'); return el.hidden ? '' : el.textContent; })()");
      expect(await popup.evaluate<string>("document.getElementById('new-url').value")).toBe(`http://new.example:${server.port}`);
      expect(await hint()).toBe("Fills on any address at new.example.");
      await setValue(popup, "#new-url", "https://login.bank.example");
      expect(await hint()).toBe("Fills on login.bank.example and any other address at bank.example.");
      await setValue(popup, "#new-url", "");
      expect(await hint()).toBe("Without a website, this login is never suggested for filling.");
      await setValue(popup, "#new-url", "ftp://new.example");
      expect(await hint()).toBe("");
      await clickText(popup, ".input-box .btn", "Generate");
      await until(
        () => popup.evaluate<number>("document.getElementById('new-password').value.length"),
        (length) => length === 20,
      );
      await popup.click("button[type=submit]");
      await popup.waitForSelector("#new-url-error:not([hidden])");
      expect(await popup.evaluate<string>("document.getElementById('new-url').getAttribute('aria-describedby')")).toBe("new-url-error");
      expect(await popup.evaluate<string>("document.getElementById('new-url-error').textContent")).toBe(
        "Enter a website address, such as example.com, or leave this empty.",
      );
      expect(await hint()).toBe("");
      await setValue(popup, "#new-url", "http://new.example");
      expect(await popup.evaluate<string>("document.getElementById('new-url').getAttribute('aria-describedby')")).toBe("new-url-hint");
      await popup.click("button[type=submit]");
      await popup.waitForSelector(".popup__notice");
      const text = await popup.evaluate<string>("document.body.innerText");
      expect(text).toContain("Saved the login for new.example to Personal.");
      expect(text).not.toContain("No saved login for");
      expect(
        await popup.evaluate<string[]>("[...document.querySelectorAll('.popup-row .row__title')].map((el) => el.textContent)"),
      ).toContain("new.example");
      await popup.click(".popup__notice .link-btn");
      await popup.waitForSelector(".empty__title");
      await popup.close();
      await page.close();
    });

    test("a new login made in the popup on a non-default port fills on its own tab", async () => {
      const page = await driver.open(url("127.0.0.1", "/login"));
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await page.front();
      await popup.click("button[aria-label='New login']");
      await popup.waitForSelector("#new-url");
      expect(await popup.evaluate<string>("document.getElementById('new-url').value")).toBe(`http://127.0.0.1:${server.port}`);
      await popup.typeInto("#new-username", "port@example.test");
      await popup.typeInto("#new-password", "e2e-Port-pw-9!");
      await popup.click("button[type=submit]");
      await popup.waitForSelector(".popup__notice");
      await popup.close();
      const menu = await openInlineMenu(page, "#u");
      expect(await menu.evaluate<string>("document.body.innerText")).toContain("port@example.test");
      await pickFills(page, menu, ".row", filledIn(page), () => openInlineMenu(page, "#u"));
      expect(await values(page)).toEqual({ u: "port@example.test", p: "e2e-Port-pw-9!" });
      await page.close();
      const other = await driver.open(otherUrl("127.0.0.1", "/login"));
      const detail = await driver.extension("popup.html");
      await detail.waitForSelector(".popup-row");
      await other.front();
      await clickText(detail, ".popup-row .row", "port@example.test");
      await detail.waitForSelector("#exact-desc");
      expect(await detail.evaluate<number>("document.querySelectorAll('#exact, input[role=switch]').length")).toBe(0);
      expect(await detail.evaluate<string>("document.getElementById('exact-desc').textContent")).toBe(
        `Fills on 127.0.0.1:${server.port} only. A login for an IP address never fills on another address or port.`,
      );
      expect(await detail.evaluate<string>("document.querySelector('.banner').textContent")).toBe(
        `Saved for 127.0.0.1:${server.port}. This tab is 127.0.0.1:${otherServer.port}, so fill is off here; copying still works.`,
      );
      await detail.close();
      await other.close();
    });

    test("a login for an IP address names the tab's port on its row and on Fill", async () => {
      const page = await driver.open(url("127.0.0.1", "/login"));
      const popup = await popupOn(page);
      expect(
        await popup.evaluate<string>("document.querySelector('[aria-labelledby=g-Suggested-for-] .row').getAttribute('aria-label')"),
      ).toEndWith(`, port@example.test, on 127.0.0.1:${server.port}`);
      await popup.evaluate("document.querySelector('[aria-labelledby=g-Suggested-for-] [aria-label=\"Open details\"]').click()");
      await popup.waitForSelector(".popup__fill .btn__label");
      expect(await popup.evaluate<string>("document.querySelector('.popup__fill .btn__label').textContent")).toBe(
        `Fill on 127.0.0.1:${server.port}`,
      );
      await popup.close();
      await page.close();
    });

    test("copying a login for another site keeps the row line whole and docks a warning that names the site", async () => {
      const page = await driver.open(url("bank.example", "/login"));
      const popup = await popupOn(page);
      expect(await copyFrom(popup, BANK.title, "Copy password")).toEqual({
        line: "Password copied for 30 s",
        fits: true,
        moved: 0,
        note: null,
      });
      expect(await copyFrom(popup, MAIL.title, "Copy password")).toEqual({
        line: "Password copied for 30 s",
        fits: true,
        moved: 0,
        note: "This login is for mail.example, not this site. Check where you paste it.",
      });
      expect(
        await popup.evaluate<boolean>(
          "(() => { const note = document.getElementById('copy-note'); return note.scrollWidth <= note.clientWidth && note.getBoundingClientRect().bottom <= document.querySelector('.popup__foot').getBoundingClientRect().top; })()",
        ),
      ).toBe(true);
      expect((await copyFrom(popup, TEAM[0].title, "Copy username")).note).toBe(
        "This login is for team.example, not this site. Check where you paste it.",
      );
      expect(await popup.evaluate<number>("document.querySelectorAll('#copy-note').length")).toBe(1);
      await sleep(600);
      await popup.click("#copy-note button");
      expect(await popup.evaluate<number>("document.querySelectorAll('#copy-note').length")).toBe(0);
      await popup.close();
      await page.close();
    });

    test("a login saved for https, the tab on http: the note and the copy warning say the scheme decides", async () => {
      const page = await driver.open(url("bank.example", "/login"));
      const popup = await popupOn(page);
      await popup.click("button[aria-label='New login']");
      await popup.waitForSelector("#new-name");
      await setValue(popup, "#new-name", "Secure Bank");
      await popup.typeInto("#new-username", "sam@bank.example");
      await popup.typeInto("#new-password", "e2e-Secure-pw-19!");
      await setValue(popup, "#new-url", `https://bank.example:${server.port}/login`);
      await popup.click("button[type=submit]");
      await popup.waitForSelector(".popup__notice");
      expect((await copyFrom(popup, "Secure Bank", "Copy password")).note).toBe(
        "This login is for a secure address (https). This tab is not secure (http). Check where you paste it.",
      );
      await clickText(popup, ".popup-row .row", "Secure Bank");
      await popup.waitForSelector(".detail__top .banner");
      expect(await popup.evaluate<string>("document.querySelector('.detail__top .banner').textContent")).toBe(
        "Saved for a secure address (https). This tab is not secure (http), so fill is off here; copying still works.",
      );
      expect(
        await popup.evaluate<string[]>("[...document.querySelectorAll('.detail__top .banner strong.ident')].map((el) => el.textContent)"),
      ).toEqual(["https", "http"]);
      await popup.click("button[aria-label='Back to list']");
      await popup.waitForSelector(".popup__notice .link-btn");
      await popup.click(".popup__notice .link-btn");
      await until(
        () => popup.evaluate<string>("document.body.innerText"),
        (text) => !text.includes("Secure Bank"),
      );
      await popup.close();
      await page.close();
    });

    test("the popup takes the height it is given and keeps its bar and footer in view", async () => {
      const host = await driver.extension("setup.html");
      await host.waitForSelector("h1");
      await host.evaluate(
        `(() => { const frame = document.createElement("iframe"); frame.id = "frame"; frame.src = "popup.html"; frame.style.cssText = "width: 360px; height: 550px; border: 0"; document.body.append(frame); })()`,
      );
      const layout = await until(
        () =>
          host.evaluate<{ inner: number; bar: number; foot: number } | null>(
            "(() => { const frame = document.getElementById('frame').contentWindow; const foot = frame.document.querySelector('.popup-row') && frame.document.querySelector('.popup__foot'); return foot ? { inner: frame.innerHeight, bar: frame.document.querySelector('.popup__bar').getBoundingClientRect().top, foot: foot.getBoundingClientRect().bottom } : null; })()",
          ),
        (value) => value !== null,
      );
      expect(layout?.inner).toBe(550);
      expect(layout?.bar).toBe(0);
      expect(layout?.foot).toBeLessThanOrEqual(550);
      await host.close();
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

    test("a pick that fills nothing leaves a notice above the list, the row as it was and copying at hand", async () => {
      const page = await driver.open(url("bank.example", `/frame?src=${encodeURIComponent(url("evil.test", "/login"))}`));
      const child = await page.frame(`evil.test:${server.port}/login`);
      await child.waitForSelector("#u");
      const popup = await popupOn(page);
      const row = `[...document.querySelectorAll(".popup-row")].find((el) => el.querySelector(".row__title").textContent === ${JSON.stringify(BANK.title)}).querySelector(".row")`;
      await popup.evaluate(`(() => { const row = ${row}; row.focus(); row.click(); })()`);
      await popup.waitForSelector("#unfilled");
      const shown = () =>
        popup.evaluate<{
          text: string[];
          role: string | null;
          warning: boolean;
          first: boolean;
          line: string;
          flash: number;
          focus: boolean;
          top: number;
        }>(
          `(() => { const notes = [...document.querySelectorAll("#unfilled")]; const note = notes[0]; const row = ${row}; return { text: notes.map((el) => el.textContent), role: note.getAttribute("role"), warning: note.classList.contains("status--warning"), first: document.getElementById("results").firstElementChild === note, line: row.querySelector(".row__sub").textContent, flash: document.querySelectorAll(".row__sub--flash").length, focus: document.activeElement === row, top: document.getElementById("results").scrollTop }; })()`,
        );
      const expected = {
        text: [UNFILLED],
        role: "note",
        warning: true,
        first: true,
        line: BANK.username,
        flash: 0,
        focus: true,
        top: 0,
      };
      expect(await shown()).toEqual(expected);
      expect(
        await until(
          () => popup.evaluate<string>("document.getElementById('live').textContent"),
          (text) => text !== "",
        ),
      ).toBe(UNFILLED);
      expect(await values(child)).toEqual({ u: "", p: "" });
      expect((await copyFrom(popup, BANK.title, "Copy password")).line).toBe("Password copied for 30 s");
      await popup.typeInto("[role=searchbox]", "x");
      await until(
        () => popup.evaluate<number>("document.querySelectorAll('#unfilled').length"),
        (count) => count === 0,
      );
      await popup.press("Backspace");
      await popup.waitForSelector("#unfilled");
      expect(await shown()).toEqual({ ...expected, focus: false });
      expect(await popup.evaluate<string>("document.getElementById('live').textContent")).not.toBe(UNFILLED);
      await popup.close();
      await page.close();
    });

    test("a pick in the popup never fills a cross-site frame, and the details view says so beside Fill", async () => {
      const page = await driver.open(url("bank.example", `/frame?src=${encodeURIComponent(url("evil.test", "/login"))}`));
      const child = await page.frame(`evil.test:${server.port}/login`);
      await child.waitForSelector("#u");
      const popup = await popupOn(page);
      await popup.evaluate<void>(
        `(() => {
          const send = chrome.runtime.sendMessage.bind(chrome.runtime);
          chrome.runtime.sendMessage = async (message) => {
            const answer = await send(message);
            if (message.kind !== "popup:list") return answer;
            chrome.runtime.sendMessage = send;
            await new Promise((release) => { window.releaseList = release; });
            return answer;
          };
          document.querySelector("[role=searchbox]").dispatchEvent(new Event("input", { bubbles: true }));
        })()`,
      );
      await until(
        () => popup.evaluate<string>("typeof window.releaseList"),
        (type) => type === "function",
      );
      await popup.evaluate(
        `[...document.querySelectorAll(".popup-row")].find((el) => el.querySelector(".row__title").textContent === ${JSON.stringify(BANK.title)}).querySelector("button[aria-label='Open details']").click()`,
      );
      await popup.waitForSelector(".popup__fill .btn--primary");
      expect(await popup.evaluate<number>("document.querySelectorAll('#unfilled').length")).toBe(0);
      await popup.evaluate("(() => { const fill = document.querySelector('.popup__fill .btn--primary'); fill.focus(); fill.click(); })()");
      await popup.waitForSelector("#unfilled");
      await popup.evaluate<void>("window.releaseList()");
      expect(
        await popup.evaluate<{ text: string; after: boolean; focus: boolean }>(
          `(() => { const note = document.getElementById("unfilled"); const fill = document.querySelector(".popup__fill .btn--primary"); return { text: note.textContent, after: fill.nextElementSibling === note, focus: document.activeElement === fill }; })()`,
        ),
      ).toEqual({ text: UNFILLED, after: true, focus: true });
      expect(await values(child)).toEqual({ u: "", p: "" });
      await popup.click("button[aria-label='Back to list']");
      await popup.waitForSelector(".popup-row");
      expect(await popup.evaluate<string[]>("[...document.querySelectorAll('#unfilled')].map((el) => el.textContent)")).toEqual([UNFILLED]);
      await popup.close();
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

    test("a sandboxed document on a saved host gets no marker, no menu and no fill", async () => {
      const page = await driver.open(url("bank.example", "/sandbox"));
      await page.waitForSelector("#u");
      expect(await page.evaluate<string>("self.origin")).toBe("null");
      const field = await rect(page, "#p");
      await page.mouseClick(field.x, field.y);
      await sleep(1000);
      expect(await page.evaluate<number>("document.querySelectorAll('obsidian-marker, obsidian-menu').length")).toBe(0);
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await page.front();
      const filled = await popup.evaluate<boolean>(
        `(async () => { const list = await chrome.runtime.sendMessage({ kind: "popup:list", query: "", vault: null }); const item = list.items.find((entry) => entry.title === ${JSON.stringify(BANK.title)}); return chrome.runtime.sendMessage({ kind: "popup:fill", vault: item.vault, id: item.id }); })()`,
      );
      expect(filled).toBe(false);
      expect(await values(page)).toEqual({ u: "", p: "" });
      await popup.close();
      await page.close();
    });

    test("a new-password field offers a generated password and fills both fields", async () => {
      const page = await driver.open(url("new.example", "/signup"));
      const menu = await openInlineMenu(page, "#p");
      await menu.waitForSelector(".well .secret span");
      const generated = await menu.evaluate<string>("document.querySelector('.well .secret').textContent");
      expect(generated.length).toBe(20);
      expect(await menu.evaluate<string>("document.activeElement.textContent")).toBe("Use this password");
      expect(await menu.evaluate<string>("document.querySelector('[aria-label=\"Generate another\"]').dataset.tip")).toBe("end");
      await menu.click(".btn--primary");
      const both = await filled(() =>
        page.evaluate<{ p: string; p2: string }>(`({ p: document.getElementById("p").value, p2: document.getElementById("p2").value })`),
      );
      expect(both).toEqual({ p: generated, p2: generated });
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
      await promptSettled();
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Save this login?");
      expect(await prompt.evaluate<string>("document.body.innerText")).not.toContain("e2e-New-pw-3!not-real");
      expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe("nina@new.example");
      expect(await prompt.evaluate<boolean>("document.getElementById('username-hint') === null")).toBe(true);
      await pressPrompt(prompt, "button[type=submit]");
      await until(
        () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
        (title) => title === "Saved",
      );
      expect(await loginRow(prompt)).toEqual(["new.example", "nina@new.example"]);
      await page.close();

      const again = await driver.open(url("new.example", "/login"));
      const menu = await openInlineMenu(again, "#u");
      expect(await menu.evaluate<string>("document.body.innerText")).toContain("nina@new.example");
      await again.close();
    });

    test("the prompt refuses a press while html can move it, and counts one after it settles again", async () => {
      const { page, prompt } = await submitLogin("new.example", "wren@new.example", "e2e-Wren-pw-21!not-real");
      await prompt.waitForSelector(".link-btn");
      expect(await title(prompt)).toBe("Update saved password?");
      await page.evaluate(`document.documentElement.style.willChange = "transform"`);
      await prompt.click(".link-btn");
      await prompt.waitForSelector("#refused[role=alert]", 5000);
      expect(await title(prompt)).toBe("Update saved password?");
      await prompt.click(".link-btn");
      await sleep(300);
      expect(await title(prompt)).toBe("Update saved password?");
      await page.evaluate(`document.documentElement.style.willChange = ""`);
      await promptSettled();
      await prompt.click(".link-btn");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      await notNow(page, prompt);
      await page.close();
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
      await promptSettled();
      await pressPrompt(prompt, "button[type=submit]");
      await until(
        () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
        (title) => title === "Saved",
      );
      expect(await loginRow(prompt)).toEqual([MAIL.title, MAIL.username]);
      await page.close();

      const again = await driver.open(url("mail.example", "/login"));
      const menu = await openInlineMenu(again, "#u");
      await pickFills(again, menu, ".row", filledIn(again), () => openInlineMenu(again, "#u"));
      expect(await values(again)).toEqual({ u: MAIL.username, p: "e2e-Mail-changed-4!" });
      await again.close();
    });

    test("a typed password that is already saved gets no prompt, whatever username the page set", async () => {
      for (const planted of [MAIL.username, "page@evil.test", ""]) {
        const page = await driver.open(url("mail.example", "/login"));
        await setValue(page, "#u", planted);
        await page.typeInto("#p", "e2e-Mail-changed-4!");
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
      }
    });

    test("one saved login and a different typed password ask to update it, whatever username the page set", async () => {
      for (const planted of [MAIL.username, "page@evil.test", ""]) {
        const page = await driver.open(url("mail.example", "/login"));
        await setValue(page, "#u", planted);
        await page.typeInto("#p", "e2e-Mail-other-15!");
        await page.click("#go");
        await page.waitForSelector("#welcome");
        const prompt = await page.frame("save-prompt.html");
        await prompt.waitForSelector("button[type=submit]");
        expect(await title(prompt)).toBe("Update saved password?");
        expect(await prompt.evaluate<string>("document.querySelector('.row__sub').textContent")).toBe(MAIL.username);
        expect(await prompt.evaluate<number>("document.querySelectorAll('input[type=radio]').length")).toBe(0);
        await page.close();
      }
    });

    test("several saved logins ask which one to update, with none chosen", async () => {
      const page = await driver.open(url("team.example", "/login"));
      await setValue(page, "#u", TEAM[1].username);
      await page.typeInto("#p", "e2e-Team-new-16!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("input[type=radio]");
      await promptSettled();
      expect(await title(prompt)).toBe("Update saved password?");
      expect(
        (await prompt.evaluate<string[]>("[...document.querySelectorAll('label.option .ident')].map((el) => el.textContent)")).sort(),
      ).toEqual(TEAM.map((member) => member.username).sort());
      expect(await prompt.evaluate<string>("document.querySelector('legend').textContent")).toBe("Choose the login to update");
      expect(await prompt.evaluate<number>("document.querySelectorAll('input[type=radio]:checked').length")).toBe(0);
      expect(await prompt.evaluate<string>("document.querySelector('legend').id")).toBe("choice");
      expect(await prompt.evaluate<string>("document.querySelector('button[type=submit]').getAttribute('aria-disabled')")).toBe("true");
      expect(await prompt.evaluate<string>("document.querySelector('button[type=submit]').getAttribute('aria-describedby')")).toBe(
        "choice",
      );
      expect(await prompt.evaluate<boolean>("document.querySelector('button[type=submit]').disabled")).toBe(false);
      await clickText(prompt, "label.option", TEAM[0].username);
      expect(await prompt.evaluate<boolean>("document.querySelector('button[type=submit]').hasAttribute('aria-disabled')")).toBe(false);
      expect(await prompt.evaluate<boolean>("document.querySelector('button[type=submit]').hasAttribute('aria-describedby')")).toBe(false);
      await pressPrompt(prompt, "button[type=submit]");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      await page.close();

      for (const [member, password] of [
        [TEAM[0], "e2e-Team-new-16!"],
        [TEAM[1], TEAM[1].password],
      ] as const) {
        const again = await driver.open(url("team.example", "/login"));
        const open = async () => {
          const menu = await openInlineMenu(again, "#u");
          await menu.evaluate(
            `[...document.querySelectorAll(".row")].find((row) => row.textContent.includes(${JSON.stringify(member.username)})).id = "pick"`,
          );
          return menu;
        };
        await pickFills(again, await open(), "#pick", filledIn(again), open);
        expect(await values(again)).toEqual({ u: member.username, p: password });
        await again.close();
      }
    });

    test("a mouse press on Update with no login chosen draws the focus ring on the first login", async () => {
      const page = await driver.open(url("team.example", "/login"));
      await setValue(page, "#u", TEAM[1].username);
      await page.typeInto("#p", "e2e-Team-new-21!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("input[type=radio]");
      await promptSettled();
      const box = await prompt.evaluate<{ x: number; y: number; w: number; h: number }>(
        `(() => { const r = document.querySelector("button[type=submit]").getBoundingClientRect(); return { x: r.x, y: r.y, w: r.width, h: r.height }; })()`,
      );
      const left = await page.evaluate<number>("innerWidth - 332");
      await page.mouseClick(left + box.x + box.w / 2, 12 + box.y + box.h / 2);
      await sleep(400);
      expect(await title(prompt)).toBe("Update saved password?");
      expect(await prompt.evaluate<boolean>("document.activeElement === document.querySelector('input[type=radio]')")).toBe(true);
      expect(await prompt.evaluate<number>("document.querySelectorAll('input[type=radio]:checked').length")).toBe(0);
      const ring = await prompt.evaluate<{ style: string; width: string }>(
        `(() => { const s = getComputedStyle(document.querySelector("input[type=radio]")); return { style: s.outlineStyle, width: s.outlineWidth }; })()`,
      );
      expect(ring).toEqual({ style: "solid", width: "2px" });
      await page.close();
    });

    test("a press or Enter on Update with no login chosen changes nothing, and Enter in the list says why", async () => {
      const page = await driver.open(url("team.example", "/login"));
      await setValue(page, "#u", TEAM[1].username);
      await page.typeInto("#p", "e2e-Team-new-19!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("input[type=radio]");
      const onFirst = () => prompt.evaluate<boolean>("document.activeElement === document.querySelector('input[type=radio]')");
      const said = () => prompt.evaluate<string>("document.getElementById('live')?.textContent ?? ''");
      const unchanged = async () => {
        expect(await title(prompt)).toBe("Update saved password?");
        expect(await prompt.evaluate<number>("document.querySelectorAll('input[type=radio]:checked').length")).toBe(0);
      };
      await prompt.evaluate("document.querySelector('button[type=submit]').click()");
      await sleep(500);
      expect(await onFirst()).toBe(true);
      await unchanged();

      const heading = await prompt.evaluate<{ x: number; y: number }>(
        `(() => { const r = document.getElementById("title").getBoundingClientRect(); return { x: r.x + 8, y: r.y + r.height / 2 }; })()`,
      );
      await page.mouseClick((await page.evaluate<number>("innerWidth - 332")) + heading.x, 12 + heading.y);
      await prompt.evaluate("document.querySelector('button[type=submit]').focus()");
      await page.press("Enter");
      expect(await until(onFirst, (there) => there)).toBe(true);
      await unchanged();
      expect(await said()).toBe("");

      await page.press("Enter");
      expect(await until(said, (text) => text !== "")).toBe("Choose the login to update");
      expect(await onFirst()).toBe(true);
      await unchanged();
      expect(await prompt.evaluate<number>("document.documentElement.scrollHeight - innerHeight")).toBe(0);
      await page.close();

      for (const [member, password] of [
        [TEAM[0], "e2e-Team-new-16!"],
        [TEAM[1], TEAM[1].password],
      ] as const) {
        const again = await driver.open(url("team.example", "/login"));
        const open = async () => {
          const menu = await openInlineMenu(again, "#u");
          await menu.evaluate(
            `[...document.querySelectorAll(".row")].find((row) => row.textContent.includes(${JSON.stringify(member.username)})).id = "pick"`,
          );
          return menu;
        };
        await pickFills(again, await open(), "#pick", filledIn(again), open);
        expect(await values(again)).toEqual({ u: member.username, p: password });
        await again.close();
      }
    });

    async function crowdPrompt(): Promise<{ page: Tab; prompt: Frame }> {
      const page = await driver.open(url("crowd.example", "/login"));
      await setValue(page, "#u", CROWD[1].username);
      await page.typeInto("#p", "e2e-Crowd-new-18!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("input[type=radio]");
      await sleep(500);
      return { page, prompt };
    }

    test("five saved logins scroll the prompt body, never the prompt frame", async () => {
      const { page, prompt } = await crowdPrompt();
      expect(await prompt.evaluate<number>("document.querySelectorAll('input[type=radio]').length")).toBe(CROWD.length);
      expect(await prompt.evaluate<number>("document.documentElement.scrollHeight - innerHeight")).toBe(0);
      expect(
        await prompt.evaluate<boolean>(
          "(() => { const b = document.querySelector('.inpage__body'); return b.scrollHeight > b.clientHeight; })()",
        ),
      ).toBe(true);
      await page.close();
    });

    test("a long name and username in the several-logins list wrap instead of scrolling sideways", async () => {
      const { page, prompt } = await crowdPrompt();
      expect(await prompt.evaluate<string>("document.body.innerText")).toContain(CROWD[0].username);
      expect(
        await prompt.evaluate<number>(
          "(() => { const b = document.querySelector('.inpage__body'); return b.scrollWidth - b.clientWidth; })()",
        ),
      ).toBe(0);
      await page.close();
    });

    test("a new login keeps only the username typed in the prompt, never one the page set", async () => {
      const page = await driver.open(url("save.example", "/login"));
      await setValue(page, "#u", "planted@evil.test");
      await page.typeInto("#p", "e2e-Save-pw-17!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("#username");
      await promptSettled();
      expect(await title(prompt)).toBe("Save this login?");
      expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe("");
      const hint = () =>
        prompt.evaluate<string>(
          "document.getElementById(document.getElementById('username').getAttribute('aria-describedby'))?.textContent ?? ''",
        );
      expect(await hint()).toBe("Obsidian only reads a username you type or paste on the page. Add it here to save it.");
      await setValue(prompt, "#username", "  sam@save.example ");
      expect(await hint()).toBe("Obsidian only reads a username you type or paste on the page. Add it here to save it.");
      await pressPrompt(prompt, "button[type=submit]");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      await page.close();

      const again = await driver.open(url("save.example", "/login"));
      const menu = await openInlineMenu(again, "#u");
      expect(await menu.evaluate<string>("document.body.innerText")).not.toContain("planted@evil.test");
      await pickFills(again, menu, ".row", filledIn(again), () => openInlineMenu(again, "#u"));
      expect(await values(again)).toEqual({ u: "sam@save.example", p: "e2e-Save-pw-17!" });
      await again.close();
    });

    test("only the prompt frame can turn Update into Save, once, by the capture's ID and with the captured values", async () => {
      const page = await driver.open(url("save.example", "/login"));
      await page.typeInto("#u", "x@save.example");
      await page.typeInto("#p", "e2e-Cond-pw-18!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector(".link-btn");
      expect(await title(prompt)).toBe("Update saved password?");
      const token = new URL(prompt.url()).hash.slice(1);
      const asNew = (frame: Frame, key: string, extra: object = {}) =>
        frame.evaluate<unknown>(`chrome.runtime.sendMessage(${JSON.stringify({ kind: "prompt:as-new", token: key, ...extra })})`);

      expect(await page.evaluate<string>("typeof globalThis.chrome?.runtime?.sendMessage")).toBe("undefined");

      const other = await driver.extension("settings.html");
      expect(await asNew(other, token)).not.toBe(true);
      await other.close();
      await sleep(300);
      expect(await title(prompt)).toBe("Update saved password?");

      await page.evaluate(
        `(() => { const f = document.createElement("iframe"); f.src = ${JSON.stringify(`${prompt.url().split("#")[0]}?forged#${token}`)}; document.body.append(f); })()`,
      );
      const forged = await page.frame("save-prompt.html?forged");
      await sleep(500);
      expect(await forged.evaluate<number>("document.getElementById('prompt').childElementCount")).toBe(0);
      expect(await asNew(forged, token)).not.toBe(true);
      await sleep(300);
      expect(await title(prompt)).toBe("Update saved password?");

      await prompt.evaluate("document.querySelector('.link-btn').click()");
      await sleep(500);
      expect(await title(prompt)).toBe("Update saved password?");

      expect(await asNew(prompt, token, { username: "planted@evil.test", password: "planted-pw" })).toBe(true);
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe("x@save.example");
      await prompt.click("[aria-label='Show password']");
      expect(await prompt.evaluate<string>("document.getElementById('secret-password').textContent")).toBe("e2e-Cond-pw-18!");
      expect(await asNew(prompt, token)).not.toBe(true);
      expect(await title(prompt)).toBe("Save this login?");
      await notNow(page, prompt);
      await page.close();

      const next = await driver.open(url("save.example", "/login"));
      await next.typeInto("#u", "y@save.example");
      await next.typeInto("#p", "e2e-Cond-pw-20!");
      await next.click("#go");
      await next.waitForSelector("#welcome");
      const fresh = await next.frame("save-prompt.html");
      await fresh.waitForSelector(".link-btn");
      expect(await asNew(fresh, token)).not.toBe(true);
      await sleep(300);
      expect(await title(fresh)).toBe("Update saved password?");
      await next.close();
    });

    test("a second account gets Save through the link, and the saved login keeps its password", async () => {
      const page = await driver.open(url("save.example", "/login"));
      await page.typeInto("#u", "second@save.example");
      await page.typeInto("#p", "e2e-Second-pw-19!");
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector(".link-btn");
      await promptSettled();
      expect(await title(prompt)).toBe("Update saved password?");
      expect(await prompt.evaluate<string>("document.querySelector('.link-btn').textContent")).toBe("Save as a new login instead");
      await pressPrompt(prompt, ".link-btn");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      expect(await prompt.evaluate<string>("document.getElementById('username').value")).toBe("second@save.example");
      expect(await prompt.evaluate<string>("document.activeElement?.id ?? ''")).toBe("title");
      await pressPrompt(prompt, "button[type=submit]");
      expect(
        await until(
          () => title(prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      await page.close();

      const again = await driver.open(url("save.example", "/login"));
      const menu = await openInlineMenu(again, "#u");
      const text = await menu.evaluate<string>("document.body.innerText");
      expect(text).toContain("sam@save.example");
      expect(text).toContain("second@save.example");
      const mark = `[...document.querySelectorAll(".row")].find((row) => row.textContent.includes("sam@save.example")).id = "pick"`;
      await menu.evaluate(mark);
      const open = async () => {
        const fresh = await openInlineMenu(again, "#u");
        await fresh.evaluate(mark);
        return fresh;
      };
      await pickFills(again, menu, "#pick", filledIn(again), open);
      expect(await values(again)).toEqual({ u: "sam@save.example", p: "e2e-Save-pw-17!" });
      await again.close();
    });

    test("#58: prompt labels fit, accept the pointer and close on Escape without moving focus", async () => {
      const { page, prompt } = await submitLogin("new.example", "tips@new.example", "e2e-Tips-pw-21!not-real");
      await page.resize(320, 620);
      for (const label of ["More options", "Dismiss"]) {
        await page.press("Tab");
        await prompt.waitForSelector(`[aria-label="${label}"]:focus-visible`);
        const visible = () =>
          prompt.evaluate<boolean>(`(() => {
            const tip = document.activeElement.closest("[data-tip]");
            const style = getComputedStyle(tip, "::after");
            const { right, bottom } = tip.getBoundingClientRect();
            const left = right - parseFloat(style.width);
            return style.opacity === "1" && left >= 0 && right <= innerWidth &&
              document.elementFromPoint(right - 12, bottom + 2) === tip &&
              document.elementFromPoint(left + 8, bottom + 16) === tip;
          })()`);
        expect(await until(visible, Boolean)).toBe(true);
        await page.press("Escape");
        await prompt.waitForSelector(`[aria-label="${label}"]:focus-visible`);
        expect(await visible()).toBe(false);
      }
      await page.close();
    });

    test("More options on a very long site name stays inside the prompt and shows the whole name", async () => {
      const { page, prompt } = await submitLogin(LONG_HOST, "lena@long.example", "e2e-Long-pw-18!");
      await prompt.evaluate("document.querySelector('[aria-label=\"More options\"]').click()");
      await prompt.waitForSelector(".menu__item");
      const menu = await prompt.evaluate<{
        left: number;
        right: number;
        frame: number;
        scroll: number;
        client: number;
        label: string;
        whole: boolean;
      }>(
        `(() => {
          const menu = document.querySelector(".menu");
          const box = menu.getBoundingClientRect();
          const label = menu.querySelector(".menu__text span");
          return { left: box.left, right: box.right, frame: innerWidth, scroll: menu.scrollWidth, client: menu.clientWidth, label: label.textContent, whole: label.clientWidth > 0 && label.scrollWidth <= label.clientWidth };
        })()`,
      );
      expect(menu.label).toBe(`Never ask on ${LONG_HOST}`);
      expect(menu.whole).toBe(true);
      expect(menu.left).toBeGreaterThanOrEqual(8);
      expect(menu.right).toBeLessThanOrEqual(menu.frame - 8);
      expect(menu.scroll).toBe(menu.client);
      await page.close();
    });

    test("never asking on a site stops its prompts while locked, with Undo in the prompt and Ask again in Settings", async () => {
      const first = await submitLogin("bank-example.test", "quinn@bank-example.test", "e2e-Never-pw-7!");
      expect(await title(first.prompt)).toBe("Save this login?");
      await first.prompt.evaluate("document.querySelector('[aria-label=\"More options\"]').click()");
      await first.prompt.waitForSelector(".menu__item");
      expect(
        await first.prompt.evaluate<string>(
          "getComputedStyle(document.querySelector('[aria-label=\"More options\"]').closest('[data-tip]'), '::after').display",
        ),
      ).toBe("none");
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

      await lockNow();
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

      await unlock();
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

    test("local preferences stay in trusted extension contexts when the browser supports it", async () => {
      const pageUrl = url("bank.example", "/login");
      const page = await driver.open(pageUrl);
      const assertStorageBoundary = async () => {
        const settings = await driver.extension("settings.html");
        await settings.waitForSelector("#clear");
        const result = await settings.evaluate<{ trusted: boolean; isolated: string } | "unsupported">(`
          (async () => {
            if (typeof chrome.storage.local.setAccessLevel !== "function") return "unsupported";
            const key = "fixture-storage-access";
            await chrome.storage.local.set({ [key]: true });
            try {
              const [tab] = await chrome.tabs.query({ url: ${JSON.stringify(pageUrl)} });
              const [isolated] = await chrome.scripting.executeScript({
                target: { tabId: tab.id },
                func: async (key) => {
                  try {
                    await chrome.storage.local.get(key);
                    return "allowed";
                  } catch {
                    return "denied";
                  }
                },
                args: [key],
              });
              return { trusted: (await chrome.storage.local.get(key))[key], isolated: isolated.result };
            } finally {
              await chrome.storage.local.remove(key);
            }
          })()
        `);
        if (name === "chromium" || result !== "unsupported") {
          expect(result).toEqual({ trusted: true, isolated: "denied" });
        } else {
          expect(await settings.evaluate("typeof chrome.storage.local.setAccessLevel")).toBe("undefined");
        }
        await settings.close();
      };
      await assertStorageBoundary();
      if (driver.stopWorker) {
        await driver.stopWorker();
        await unlock(page);
        await assertStorageBoundary();
      }
      await page.close();
    });

    test("settings lead to the browser's own offer to save passwords", async () => {
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#own-offer");
      const tabs = () => settings.evaluate<number[]>("chrome.tabs.query({}).then((tabs) => tabs.map((tab) => tab.id))");
      const label = () => settings.evaluate<string>("document.getElementById('own-offer').textContent");
      const before = await tabs();
      if (driver.name === "firefox") {
        expect(await label()).toBe("Copy the address");
        await settings.click("#own-offer");
        expect(await until(label, (text) => text === "Address copied")).toBe("Address copied");
        expect(await tabs()).toEqual(before);
      } else {
        expect(await label()).toBe("Open password settings");
        await settings.click("#own-offer");
        const opened = (await until(tabs, (now) => now.length > before.length)).filter((id) => !before.includes(id));
        expect(opened).toHaveLength(1);
        await settings.evaluate(`chrome.tabs.remove(${opened[0]})`);
      }
      await settings.close();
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

    test("unlock writes nothing: each waiting login becomes its page's save or update prompt", async () => {
      const gone = await submitLogin("new.example", "gone@new.example", "e2e-Gone-pw-10!");
      expect(await title(gone.prompt)).toBe("Unlock to save this login");
      await gone.page.close();
      const other = await submitLogin("evil.test", "olive@evil.test", "e2e-Other-pw-11!");
      expect(await title(other.prompt)).toBe("Unlock to save this login");
      const fresh = await submitLogin("bank-example.test", "carol@bank-example.test", "e2e-Waiting-pw-8!");
      expect(await title(fresh.prompt)).toBe("Unlock to save this login");
      await unlock(fresh.page);
      expect(
        await until(
          () => title(fresh.prompt),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row", 20000);
      expect(await popup.evaluate<string>("document.body.innerText")).not.toContain("carol@bank-example.test");
      await popup.close();
      await fresh.page.front();
      await promptSettled();
      await pressPrompt(fresh.prompt, "button[type=submit]");
      expect(
        await until(
          () => title(fresh.prompt),
          (text) => text === "Saved",
        ),
      ).toBe("Saved");
      expect(await fresh.prompt.evaluate<string>("document.querySelector('.inpage__body p').textContent")).toBe(
        "bank-example.test saved to Personal.",
      );
      expect(
        await until(
          () => title(other.prompt),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      await other.page.close();
      await fresh.page.close();
      for (const [host, username] of [
        ["new.example", "gone@new.example"],
        ["evil.test", "olive@evil.test"],
      ]) {
        const page = await driver.open(url(host, "/login"));
        expect(await (await openInlineMenu(page, "#u")).evaluate<string>("document.body.innerText")).not.toContain(username);
        await page.close();
      }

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
      await pickFills(again, menu, ".row", filledIn(again), () => openInlineMenu(again, "#u"));
      expect(await values(again)).toEqual({ u: MAIL.username, p: "e2e-Mail-changed-4!" });
      await again.close();
    });

    async function unlockFromPopupWith(page: Tab): Promise<{ text: string; strong: string[]; classes: string; role: string }> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("#pw");
      await page.front();
      await popup.typeInto("#pw", PASSWORD);
      await popup.press("Enter");
      await popup.waitForSelector(".popup__notice", 20000);
      const notice = {
        text: await popup.evaluate<string>("document.querySelector('.popup__notice').textContent"),
        strong: await popup.evaluate<string[]>(
          "[...document.querySelectorAll('.popup__notice strong')].map((el) => el.className + ':' + el.textContent)",
        ),
        classes: await popup.evaluate<string>("document.querySelector('.popup__notice').className"),
        role: await popup.evaluate<string>("document.querySelector('.popup__notice').getAttribute('role')"),
      };
      await popup.close();
      return notice;
    }

    test("unlocking with a changed password and several saved logins names the site, not a login", async () => {
      await lockNow();
      const waiting = await submitLogin("team.example", TEAM[1].username, "e2e-Team-waiting-21!");
      expect(await title(waiting.prompt)).toBe("Unlock to save this login");
      const notice = await unlockFromPopupWith(waiting.page);
      expect(notice.classes).toBe("banner status--info popup__notice");
      expect(notice.role).toBe("status");
      expect(notice.strong).toEqual(["ident:team.example"]);
      expect(notice.text).toBe(
        "The password you just used on team.example is different from each saved login. Nothing was changed. The page now asks which one to update.",
      );
      await waiting.page.close();
    });

    test("unlocking with a changed password and one saved login still names that login", async () => {
      await lockNow();
      const waiting = await submitLogin("mail.example", MAIL.username, "e2e-Mail-waiting-22!");
      expect(await title(waiting.prompt)).toBe("Unlock to save this login");
      const notice = await unlockFromPopupWith(waiting.page);
      expect(notice.classes).toBe("banner status--info popup__notice");
      expect(notice.role).toBe("status");
      expect(notice.text).toBe(
        "Example Mail is already saved with a different password. Nothing was changed. The page now asks whether to update it.",
      );
      await waiting.page.close();
    });

    test("going back to the login page shows the waiting prompt again, never an empty frame", async () => {
      const { page, prompt } = await submitLogin("sso.example", "back@sso.example", "e2e-Back-pw-20!");
      expect(await title(prompt)).toBe("Save this login?");
      await page.back();
      await page.waitForSelector("#go");
      expect(
        await until(
          async () => title(await page.frame("save-prompt.html")).catch(() => ""),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      await page.close();
    });

    test("stopping the background worker keeps a login waiting on a page that does not navigate", async () => {
      if (!driver.stopWorker) return;
      await lockNow();
      const page = await driver.open(url("new.example", "/stay"));
      await driver.stopWorker();
      await page.typeInto("#u", "stay@new.example");
      await page.typeInto("#p", "e2e-Stay-pw-30!");
      await page.click("#go");
      const text = () =>
        page
          .frame("save-prompt.html", 2000)
          .then((frame) => title(frame))
          .catch(() => "");
      expect(await until(text, (shown) => shown === "Unlock to save this login", 20000)).toBe("Unlock to save this login");
      await driver.stopWorker();
      expect(await until(text, (shown) => shown === "Unlock to save this login", 20000)).toBe("Unlock to save this login");
      await unlock(page);
      expect(await until(text, (shown) => shown === "Update saved password?", 20000)).toBe("Update saved password?");
      const prompt = await page.frame("save-prompt.html");
      const shown = await prompt.evaluate<string>("document.body.innerText");
      expect(shown).toContain("new.example");
      expect(shown).not.toContain("e2e-Stay-pw-30!");
      await page.close();
    });

    test("a saved login without a password still gets a save prompt, and unlock works with it waiting", async () => {
      const unlocked = await submitLogin("sso.example", SSO.username, "e2e-Sso-pw-14!");
      expect(await title(unlocked.prompt)).toBe("Save this login?");
      await unlocked.page.close();

      await lockNow();
      const waiting = await submitLogin("sso.example", SSO.username, "e2e-Sso-pw-15!");
      expect(await title(waiting.prompt)).toBe("Unlock to save this login");
      await unlock(waiting.page);
      expect(
        await until(
          () => title(waiting.prompt),
          (text) => text === "Save this login?",
        ),
      ).toBe("Save this login?");
      await waiting.page.close();
    });

    test("after unlocking, an already-saved typed login leaves Already saved in the prompt", async () => {
      await lockNow();
      const waiting = await submitLogin("save.example", "sam@save.example", "e2e-Save-pw-17!");
      expect(await title(waiting.prompt)).toBe("Unlock to save this login");
      await unlock(waiting.page);
      expect(
        await until(
          () => title(waiting.prompt),
          (text) => text === "Already saved",
        ),
      ).toBe("Already saved");
      expect(await waiting.prompt.evaluate<string>("document.querySelector('.inpage__body p').textContent")).toBe(
        "save.example is already saved with this password. Nothing was changed.",
      );
      expect(await loginRow(waiting.prompt)).toEqual(["save.example", "sam@save.example"]);
      expect(await waiting.prompt.evaluate<string>("document.body.innerText")).not.toContain("e2e-Save-pw-17!");
      await waiting.page.close();
    });

    test("settings are read-only while locked, and removing the vault clears it", async () => {
      await lockNow();
      const settings = await driver.extension("settings.html");
      await settings.waitForSelector("#lock");
      expect(await settings.evaluate<boolean>("document.getElementById('lock').disabled")).toBe(true);
      expect(await settings.evaluate<boolean>("document.getElementById('offer').disabled")).toBe(true);
      expect(await settings.evaluate<string>("document.getElementById('offer').previousElementSibling.textContent")).toBe("On");
      expect(
        await settings.evaluate<string>(
          "(() => { const style = getComputedStyle(document.getElementById('lock')); return style.opacity + ' ' + style.backgroundImage; })()",
        ),
      ).toBe("1 none");
      expect(await settings.evaluate<string>("document.querySelector('.ext-sites__note').textContent")).toBe("No sites.");
      await settings.evaluate(
        "(() => { const Real = Date; window.Date = class extends Real { constructor(...args) { super(...(args.length ? args : [2026, 11, 3, 0, 30])); } }; HTMLAnchorElement.prototype.click = () => undefined; })()",
      );
      await settings.evaluate(`
        (() => {
          const sendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
          const click = HTMLAnchorElement.prototype.click;
          let rejectNextFlush = true;
          window.copyDownloads = 0;
          HTMLAnchorElement.prototype.click = function () {
            window.copyDownloads++;
            return click.call(this);
          };
          chrome.runtime.sendMessage = (message, ...args) => {
            if (message?.kind === "settings:flush" && rejectNextFlush) {
              rejectNextFlush = false;
              return Promise.resolve(null);
            }
            return sendMessage(message, ...args);
          };
        })()
      `);
      await clickText(settings, ".setting .btn", "Save a copy");
      expect(
        await until(
          () => settings.evaluate<string>("document.getElementById('live')?.textContent ?? ''"),
          (text) => text === "Couldn’t save a copy. Try again.",
        ),
      ).toBe("Couldn’t save a copy. Try again.");
      expect(await settings.evaluate<number>("window.copyDownloads")).toBe(0);
      await clickText(settings, ".setting .btn", "Save a copy");
      expect(
        await until(
          () => settings.evaluate<string>("document.getElementById('live')?.textContent ?? ''"),
          (text) => text.startsWith("Download started:"),
        ),
      ).toBe("Download started: obsidian-vault-2026-12-03.sqlite");
      expect(await settings.evaluate<number>("window.copyDownloads")).toBe(1);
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
      const noVault = "No vault in this browser. Add a vault file and unlock it to change these settings.";
      expect(
        await until(
          () => settings.evaluate<string>("document.querySelector('.banner')?.textContent ?? ''"),
          (text) => text === noVault,
        ),
      ).toBe(noVault);
      expect(await settings.evaluate<string>("document.querySelector('.ext-sites__note').textContent")).toBe("No sites.");
      await settings.close();
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector("h1");
      expect(await popup.evaluate<string>("document.querySelector('h1').textContent")).toBe("No vault in this browser");
      await popup.close();
    });
  });
}
