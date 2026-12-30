import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import {
  chromiumDriver,
  type Driver,
  type Frame,
  firefoxDriver,
  pickFills,
  pressPrompt,
  scratch,
  type Tab,
  until,
  vaultAdded,
} from "./browsers.ts";
import { BANK, PASSWORD, websitesVaultBytes } from "./fixture.ts";
import { serve } from "./server.ts";

const browsers = (process.env.BROWSERS ?? "chromium,firefox").split(",") as ("chromium" | "firefox")[];
const dist = join(import.meta.dir, "../../dist");
const server = serve();
const at = (host: string) => `http://${host}:${server.port}/login`;
const WEBSITES = [
  "http://192.0.2.1:8080/",
  `http://mail.example:${server.port}/`,
  "not a website",
  at("bank.example"),
  "https://sso.example/",
];
const CHANGED = "e2e-Websites-changed-1!";

afterAll(() => {
  server.stop(true);
});

for (const name of browsers) {
  describe(`a login with several websites (${name})`, () => {
    let driver: Driver;

    async function openMenu(page: Tab): Promise<Frame> {
      const field = await page.evaluate<{ x: number; y: number; right: number }>(
        `(() => { const r = document.getElementById("u").getBoundingClientRect(); return { x: r.x + 4, y: r.y + r.height / 2, right: r.right }; })()`,
      );
      await page.mouseClick(field.x, field.y);
      await until(
        () => page.evaluate<number>("document.querySelectorAll('obsidian-marker').length"),
        (count) => count > 0,
      );
      await page.mouseClick(field.right - 20, field.y);
      const menu = await page.frame("inline-menu.html");
      await menu.waitForSelector("main > *");
      return menu;
    }

    async function offeredOn(host: string): Promise<boolean> {
      const page = await driver.open(at(host));
      const text = await (await openMenu(page)).evaluate<string>("document.body.innerText");
      await page.close();
      if (!text.includes(BANK.title)) expect(text).toContain("No saved login for");
      return text.includes(BANK.title);
    }

    async function fillsWith(host: string, password: string): Promise<void> {
      const page = await driver.open(at(host));
      const typed = () => page.evaluate<string[]>(`["u", "p"].map((id) => document.getElementById(id).value)`);
      await pickFills(
        page,
        await openMenu(page),
        ".row",
        async () => (await typed())[1] !== "",
        () => openMenu(page),
      );
      expect(await typed()).toEqual([BANK.username, password]);
      await page.close();
    }

    async function details(): Promise<Tab> {
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      expect(await popup.evaluate<number>("document.querySelectorAll('.popup-row').length")).toBe(1);
      await popup.click(".popup-row [aria-label='Open details']");
      await popup.waitForSelector("#exact");
      return popup;
    }

    const shownWebsites = (popup: Tab) =>
      popup.evaluate<string[]>(
        `[...document.querySelectorAll(".field-row")].filter((row) => row.querySelector("dt").textContent === "Website").map((row) => row.querySelector("dd").textContent)`,
      );

    beforeAll(async () => {
      const dir = scratch(`websites-${name}`);
      writeFileSync(join(dir, "vault.obsidian"), websitesVaultBytes(WEBSITES, at("team.example")));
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

    test("it fills on each website and a subdomain, never on a lookalike or an https website over http", async () => {
      for (const host of ["mail.example", "bank.example", "login.bank.example"]) await fillsWith(host, BANK.password);
      for (const host of ["bank.example.evil.test", "bank-example.test", "sso.example", "team.example"])
        expect({ host, offered: await offeredOn(host) }).toEqual({ host, offered: false });
    }, 120000);

    test("the popup suggests and fills it on its second website and finds it by each address", async () => {
      const page = await driver.open(at("bank.example"));
      const popup = await driver.extension("popup.html");
      await popup.waitForSelector(".popup-row");
      await page.front();
      for (const [query, found] of [
        ["mail.exam", 1],
        ["bank.exam", 1],
        ["sso.exam", 1],
        ["team.exam", 0],
      ] as const) {
        await popup.evaluate<void>(
          `(() => { const el = document.querySelector("[role=searchbox]"); el.value = ${JSON.stringify(query)}; el.dispatchEvent(new Event("input", { bubbles: true })); })()`,
        );
        const shown = found ? "1" : `No items match "${query}".`;
        expect(
          await until(
            () =>
              popup.evaluate<string>(
                `document.querySelector(".empty__title")?.textContent ?? String(document.querySelectorAll(".popup-row").length)`,
              ),
            (text) => text === shown,
          ),
        ).toBe(shown);
      }
      await popup.evaluate<void>(
        `(() => { const el = document.querySelector("[role=searchbox]"); el.value = ""; el.dispatchEvent(new Event("input", { bubbles: true })); })()`,
      );
      await popup.waitForSelector(".popup__fill:not([hidden]) .btn--primary");
      expect(await popup.evaluate<string>("document.querySelector('.popup__fill .btn--primary').textContent")).toBe("Fill on bank.example");
      await popup.click(".popup__fill .btn--primary");
      expect(
        await until(
          () => page.evaluate<string>("document.getElementById('p').value"),
          (value) => value === BANK.password,
        ),
      ).toBe(BANK.password);
      const closed = () =>
        popup.evaluate("1").then(
          () => false,
          () => true,
        );
      expect(await until(closed, Boolean)).toBe(true);
      await page.close();
    }, 60000);

    test("the exact address setting holds on each website", async () => {
      const on = await details();
      await on.click("#exact");
      const onText = `Fills on mail.example:${server.port} only.`;
      expect(
        await until(
          () => on.evaluate<string>("document.getElementById('exact-desc').textContent"),
          (text) => text === onText,
        ),
      ).toBe(onText);
      await on.close();
      for (const [host, offered] of [
        ["mail.example", true],
        ["bank.example", true],
        ["login.bank.example", false],
      ] as const)
        expect({ host, offered: await offeredOn(host) }).toEqual({ host, offered });
      const off = await details();
      await off.click("#exact");
      const offText = "Fills on any address at mail.example.";
      expect(
        await until(
          () => off.evaluate<string>("document.getElementById('exact-desc').textContent"),
          (text) => text === offText,
        ),
      ).toBe(offText);
      await off.close();
    }, 120000);

    test("a new password on the second website updates this login and keeps its websites", async () => {
      const before = await details();
      const websites = await shownWebsites(before);
      expect(websites).toEqual([WEBSITES[0], WEBSITES[1], "not a website", WEBSITES[3], "sso.example"]);
      await before.close();
      const page = await driver.open(at("bank.example"));
      await page.typeInto("#u", BANK.username);
      await page.typeInto("#p", CHANGED);
      await page.click("#go");
      await page.waitForSelector("#welcome");
      const prompt = await page.frame("save-prompt.html");
      await prompt.waitForSelector("button[type=submit]");
      expect(await prompt.evaluate<string>("document.getElementById('title').textContent")).toBe("Update saved password?");
      await new Promise((resolve) => setTimeout(resolve, 600));
      await pressPrompt(prompt, "button[type=submit]");
      await until(
        () => prompt.evaluate<string>("document.getElementById('title')?.textContent ?? ''"),
        (title) => title === "Saved",
      );
      await page.close();
      const after = await details();
      expect(await shownWebsites(after)).toEqual(websites);
      await after.close();
      for (const host of ["mail.example", "bank.example"]) await fillsWith(host, CHANGED);
    }, 120000);
  });
}
