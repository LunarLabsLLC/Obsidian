import type { BrowserContext, Page as PwPage } from "playwright-core";
import type { Browser, Page as PpPage } from "puppeteer-core";
import { mkdirSync, writeFileSync } from "node:fs";
import { launchChromium, launchFirefox } from "./browsers.ts";

const hostPath = `${import.meta.dir}/../host/stub-host.py`;

export const firefoxUuid = "5f4d1c2a-8b7e-4d39-9a51-3c0e6b2f7a10";
export const firefoxId = "s4-spike@obsidian.invalid";

export const retries: string[] = [];

async function withRetry<T>(call: () => Promise<T>): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await call();
    } catch (error: any) {
      if (attempt >= 2 || !/Receiving end does not exist|Could not establish connection/.test(String(error?.message))) throw error;
      retries.push(`${new Date().toISOString()} ${String(error.message).slice(0, 80)}`);
      await sleep(200);
    }
  }
}

export interface Tab {
  eval<T = any>(expression: string): Promise<T>;
  frameEval<T = any>(urlPart: string, expression: string): Promise<T>;
  goto(url: string): Promise<void>;
  focus(): Promise<void>;
  click(urlPart: string | undefined, selector: string): Promise<void>;
  close(): Promise<void>;
}

export interface Driver {
  name: string;
  version: string;
  extensionBase: string;
  open(url: string): Promise<Tab>;
  approval(timeoutMs?: number): Promise<{ text: string; decide(approved: boolean, account?: string): Promise<void> } | null>;
  debug<T = any>(message: object): Promise<T>;
  stopBackground?(): Promise<void>;
  close(): Promise<void>;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function pwTab(page: PwPage): Tab {
  return {
    eval: (e) => page.evaluate(e),
    async frameEval(part, e) {
      const frame = page.frames().find((f) => f.url().includes(part));
      if (!frame) throw new Error(`no frame ${part}`);
      return frame.evaluate(e);
    },
    async goto(url) {
      await page.goto(url);
    },
    focus: () => page.bringToFront(),
    async click(part, selector) {
      const frame = part ? page.frames().find((f) => f.url().includes(part)) : page.mainFrame();
      await frame!.click(selector);
    },
    close: () => page.close(),
  };
}

function ppTab(page: PpPage): Tab {
  return {
    eval: (e) => page.evaluate(e),
    async frameEval(part, e) {
      const frame = page.frames().find((f) => f.url().includes(part));
      if (!frame) throw new Error(`no frame ${part}`);
      return frame.evaluate(e);
    },
    async goto(url) {
      await page.goto(url);
    },
    focus: () => page.bringToFront(),
    async click(part, selector) {
      const frame = part ? page.frames().find((f) => f.url().includes(part)) : page.mainFrame();
      await frame!.click(selector);
    },
    close: () => page.close(),
  };
}

export async function chromiumDriver(dir: string, extension: string): Promise<Driver> {
  const context: BrowserContext = await launchChromium(dir, extension);
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const extensionBase = `chrome-extension://${new URL(worker.url()).host}`;
  let debugPage = context.pages().find((p) => p.url().includes("/debug.html"));
  if (!debugPage) debugPage = await context.waitForEvent("page", { predicate: (p) => p.url().includes("/debug.html"), timeout: 5000 }).catch(() => undefined);
  if (!debugPage) {
    debugPage = await context.newPage();
    await debugPage.goto(`${extensionBase}/debug.html`);
  }
  await debugPage.waitForFunction("typeof window.s4 === 'function'");
  return {
    name: "chromium",
    version: context.browser()?.version() ?? "unknown",
    extensionBase,
    async open(url) {
      const page = await context.newPage();
      await page.goto(url);
      return pwTab(page);
    },
    async approval(timeoutMs = 10000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const page = context.pages().find((p) => p.url().includes("/approve.html"));
        if (page) {
          await page.waitForSelector("body[data-ready='1']", { timeout: 5000 }).catch(() => {});
          const text = await page.locator("body").innerText();
          return {
            text,
            async decide(approved, account) {
              if (account) await page.locator("label", { hasText: account }).locator("input").check();
              await page.click(approved ? "#approve" : "#decline");
              await page.waitForEvent("close", { timeout: 5000 }).catch(() => {});
            },
          };
        }
        await sleep(100);
      }
      return null;
    },
    debug: (message) => withRetry(() => debugPage!.evaluate((m) => (window as any).s4(m), message)),
    async stopBackground() {
      const session = await context.newCDPSession(debugPage);
      await session.send("ServiceWorker.enable");
      await session.send("ServiceWorker.stopAllWorkers");
      await session.detach();
    },
    close: () => context.close(),
  };
}

const href = (page: PpPage) => page.evaluate("location.href").catch(() => "") as Promise<string>;

async function findPage(browser: Browser, part: string) {
  for (const page of await browser.pages()) if ((await href(page)).includes(part)) return page;
  return undefined;
}

export async function firefoxDriver(dir: string, extension: string, prefs: Record<string, unknown> = {}): Promise<Driver> {
  const browser: Browser = await launchFirefox(dir, { "extensions.webextensions.uuids": JSON.stringify({ [firefoxId]: firefoxUuid }), ...prefs });
  await browser.installExtension(extension);
  const extensionBase = `moz-extension://${firefoxUuid}`;
  let debugPage: PpPage | undefined;
  for (let i = 0; i < 100 && !debugPage; i++) {
    debugPage = await findPage(browser, "/debug.html");
    if (!debugPage) await sleep(100);
  }
  if (!debugPage) throw new Error(`debug page not visible: ${(await browser.pages()).map((p) => p.url())}`);
  await debugPage.waitForFunction("typeof window.s4 === 'function'", { timeout: 5000 });
  return {
    name: "firefox",
    version: await browser.version(),
    extensionBase,
    async open(url) {
      const page = await browser.newPage();
      await page.goto(url);
      return ppTab(page);
    },
    async approval(timeoutMs = 10000) {
      const deadline = Date.now() + timeoutMs;
      while (Date.now() < deadline) {
        const page = await findPage(browser, "/approve.html");
        if (page) {
          await page.waitForSelector("body[data-ready='1']", { timeout: 5000 }).catch(() => {});
          const text = await page.evaluate(() => document.body.innerText);
          return {
            text,
            async decide(approved, account) {
              if (account) await page.evaluate((a) => [...document.querySelectorAll("label")].find((l) => l.textContent?.includes(a))?.querySelector("input")?.click(), account);
              await page.click(approved ? "#approve" : "#decline");
              for (let i = 0; i < 50 && (await findPage(browser, "/approve.html")); i++) await sleep(100);
            },
          };
        }
        await sleep(100);
      }
      return null;
    },
    debug: (message) => withRetry(() => debugPage!.evaluate((m) => (window as any).s4(m), message)),
    close: () => browser.close(),
  };
}

export function installHosts(d: Driver, dir: string) {
  const extOrigin = `${d.extensionBase}/`;
  const make = (name: string, allow: string) => ({ name, description: "S4 stub host", path: hostPath, type: "stdio", ...(d.name === "chromium" ? { allowed_origins: [allow] } : { allowed_extensions: [allow] }) });
  const dirs = d.name === "chromium" ? [`${dir}/profile/NativeMessagingHosts`] : [`${dir}/home/.mozilla/native-messaging-hosts`];
  for (const target of dirs) {
    mkdirSync(target, { recursive: true });
    writeFileSync(`${target}/gg.scala.obsidian.s4spike.json`, JSON.stringify(make("gg.scala.obsidian.s4spike", d.name === "chromium" ? extOrigin : firefoxId)));
    writeFileSync(`${target}/gg.scala.obsidian.s4spike_denied.json`, JSON.stringify(make("gg.scala.obsidian.s4spike_denied", d.name === "chromium" ? "chrome-extension://abcdefghijklmnopabcdefghijklmnop/" : "someone-else@obsidian.invalid")));
  }
  return dirs;
}

