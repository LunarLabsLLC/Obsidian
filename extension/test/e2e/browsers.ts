import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { basename, join } from "node:path";
import { type BrowserContext, chromium, type Page as PwPage } from "playwright-core";
import puppeteer, { type Browser as PpBrowser, type Frame as PpFrame, type Page as PpPage } from "puppeteer-core";

export const HOSTS = [
  "bank.example",
  "login.bank.example",
  "mail.example",
  "new.example",
  "evil.test",
  "bank.example.evil.test",
  "bank-example.test",
];
const FIREFOX_ID = "extension@obsidian.scala.gg";
const FIREFOX_UUID = "7c0b6a4e-3f0e-4d2b-9a7c-2e5f1d8b4c60";

export interface Frame {
  url(): string;
  evaluate<T>(expression: string): Promise<T>;
  click(selector: string): Promise<void>;
  waitForSelector(selector: string, timeout?: number): Promise<void>;
}

export interface Tab extends Frame {
  goto(url: string): Promise<void>;
  frames(): Frame[];
  frame(part: string, timeout?: number): Promise<Frame>;
  mouseClick(x: number, y: number): Promise<void>;
  typeInto(selector: string, text: string): Promise<void>;
  press(key: string): Promise<void>;
  upload(selector: string, path: string): Promise<void>;
  front(): Promise<void>;
  close(): Promise<void>;
}

export interface Driver {
  name: "chromium" | "firefox";
  version: string;
  base: string;
  open(url: string): Promise<Tab>;
  extension(page: string): Promise<Tab>;
  close(): Promise<void>;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const LAUNCH_MS = 90000;

export function scratch(name: string): string {
  const dir = join(import.meta.dir, "../../target/e2e", `${name}-${process.pid}`);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(join(dir, "home/run"), { recursive: true, mode: 0o700 });
  return dir;
}

function isolatedEnv(dir: string): Record<string, string> {
  return {
    PATH: process.env.PATH ?? "/usr/bin",
    HOME: `${dir}/home`,
    XDG_CONFIG_HOME: `${dir}/home/.config`,
    XDG_CACHE_HOME: `${dir}/home/.cache`,
    XDG_DATA_HOME: `${dir}/home/.local/share`,
    XDG_RUNTIME_DIR: `${dir}/home/run`,
    DBUS_SESSION_BUS_ADDRESS: "unix:path=/dev/null",
    LANG: "C.UTF-8",
    TZ: "Asia/Tokyo",
  };
}

type AnyFrame = {
  url(): string;
  evaluate(expression: string): Promise<unknown>;
  click(selector: string): Promise<void>;
  waitForSelector(selector: string, options?: object): Promise<unknown>;
};

function wrapFrame(frame: AnyFrame): Frame {
  return {
    url: () => frame.url(),
    evaluate: <T>(expression: string) => frame.evaluate(expression) as Promise<T>,
    click: (selector) => frame.click(selector),
    async waitForSelector(selector, timeout = 10000) {
      await frame.waitForSelector(selector, { timeout });
    },
  };
}

async function hrefIn(frame: AnyFrame): Promise<string> {
  const url = frame.url();
  return url === "about:blank" ? String(await frame.evaluate("location.href").catch(() => url)) : url;
}

async function findFrame(frames: () => AnyFrame[], part: string, timeout: number): Promise<Frame> {
  const deadline = Date.now() + timeout;
  while (Date.now() < deadline) {
    for (const frame of frames()) {
      const href = await hrefIn(frame);
      if (href.includes(part)) return { ...wrapFrame(frame), url: () => href };
    }
    await sleep(100);
  }
  throw new Error(`no frame matching ${part}: ${frames().map((frame) => frame.url())}`);
}

function pwTab(page: PwPage): Tab {
  return {
    ...wrapFrame(page.mainFrame() as unknown as AnyFrame),
    async goto(url) {
      await page.goto(url);
    },
    frames: () => page.frames().map((frame) => wrapFrame(frame as unknown as AnyFrame)),
    frame: (part, timeout = 10000) => findFrame(() => page.frames() as unknown as AnyFrame[], part, timeout),
    mouseClick: (x, y) => page.mouse.click(x, y),
    async typeInto(selector, text) {
      await page.focus(selector);
      await page.keyboard.type(text);
    },
    press: (key) => page.keyboard.press(key),
    upload: (selector, path) => page.setInputFiles(selector, path),
    front: () => page.bringToFront(),
    close: () => page.close(),
  };
}

function ppTab(page: PpPage): Tab {
  return {
    ...wrapFrame(page.mainFrame() as unknown as AnyFrame),
    async goto(url) {
      await page.goto(url);
    },
    frames: () => page.frames().map((frame: PpFrame) => wrapFrame(frame as unknown as AnyFrame)),
    frame: (part, timeout = 10000) => findFrame(() => page.frames() as unknown as AnyFrame[], part, timeout),
    mouseClick: (x, y) => page.mouse.click(x, y),
    async typeInto(selector, text) {
      await page.focus(selector);
      await page.keyboard.type(text);
    },
    press: (key) => page.keyboard.press(key as never),
    async upload(selector, path) {
      const data = readFileSync(path).toString("base64");
      await page.evaluate(
        `(() => { const bytes = Uint8Array.from(atob(${JSON.stringify(data)}), (c) => c.charCodeAt(0)); const input = document.querySelector(${JSON.stringify(selector)}); const files = new DataTransfer(); files.items.add(new File([bytes], ${JSON.stringify(basename(path))})); input.files = files.files; input.dispatchEvent(new Event("change", { bubbles: true })); })()`,
      );
    },
    front: () => page.bringToFront(),
    close: () => page.close(),
  };
}

export async function chromiumDriver(dir: string, extension: string): Promise<Driver> {
  const context: BrowserContext = await chromium.launchPersistentContext(`${dir}/profile`, {
    executablePath: process.env.CHROMIUM_PATH ?? "/usr/bin/chromium",
    headless: false,
    args: [
      "--headless=new",
      "--no-first-run",
      "--password-store=basic",
      "--use-mock-keychain",
      "--disable-features=DisableLoadExtensionCommandLineSwitch,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
      `--host-resolver-rules=${HOSTS.map((host) => `MAP ${host} 127.0.0.1`).join(",")}`,
      `--disable-extensions-except=${extension}`,
      `--load-extension=${extension}`,
    ],
    ignoreDefaultArgs: ["--disable-extensions", "--headless"],
    env: isolatedEnv(dir),
    timeout: LAUNCH_MS,
  });
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const base = `chrome-extension://${new URL(worker.url()).host}`;
  for (const page of context.pages()) if (page.url().startsWith(base)) await page.close();
  return {
    name: "chromium",
    version: context.browser()?.version() ?? "unknown",
    base,
    async open(url) {
      const page = await context.newPage();
      await page.goto(url);
      return pwTab(page);
    },
    async extension(page) {
      const tab = await context.newPage();
      await tab.goto(`${base}/${page}`);
      return pwTab(tab);
    },
    close: () => context.close(),
  };
}

async function hrefOf(page: PpPage): Promise<string> {
  return (await page.evaluate("location.href").catch(() => "")) as string;
}

export async function firefoxDriver(dir: string, extension: string): Promise<Driver> {
  mkdirSync(`${dir}/profile`, { recursive: true });
  const browser: PpBrowser = await puppeteer.launch({
    browser: "firefox",
    executablePath: process.env.FIREFOX_PATH ?? "/usr/bin/firefox",
    headless: true,
    timeout: LAUNCH_MS,
    userDataDir: `${dir}/profile`,
    env: { ...isolatedEnv(dir), MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: "1" },
    extraPrefsFirefox: {
      "extensions.webextensions.uuids": JSON.stringify({ [FIREFOX_ID]: FIREFOX_UUID }),
      "network.dns.localDomains": HOSTS.join(","),
      "network.dns.disableIPv6": true,
      "network.proxy.type": 0,
      "dom.security.https_first": false,
      "dom.security.https_first_pbm": false,
    },
  });
  await browser.installExtension(extension);
  const base = `moz-extension://${FIREFOX_UUID}`;
  let setup: PpPage | undefined;
  for (let i = 0; i < 100 && !setup; i++) {
    for (const page of await browser.pages()) if ((await hrefOf(page)).startsWith(`${base}/setup.html`)) setup = page;
    if (!setup) await sleep(100);
  }
  if (!setup) throw new Error("the extension did not open its setup page");
  const opener = setup;
  return {
    name: "firefox",
    version: await browser.version(),
    base,
    async open(url) {
      const page = await browser.newPage();
      await page.goto(url);
      return ppTab(page);
    },
    async extension(page) {
      const tab = await browser.newPage();
      const marker = `http://127.0.0.1:9/obsidian-e2e-${Math.random().toString(36).slice(2)}`;
      await tab.goto(marker).catch(() => undefined);
      const target = JSON.stringify(`${base}/${page}`);
      await opener.evaluate(
        `chrome.tabs.query({}).then((tabs) => chrome.tabs.update(tabs.find((entry) => entry.url === ${JSON.stringify(marker)}).id, { url: ${target} }))`,
      );
      for (let i = 0; i < 100 && !(await hrefOf(tab)).startsWith(`${base}/${page.split("?")[0]}`); i++) await sleep(100);
      return ppTab(tab);
    },
    async close() {
      const child = browser.process();
      await Promise.race([browser.close(), sleep(10000)]);
      if (child && child.exitCode === null) child.kill("SIGKILL");
    },
  };
}

export function hostUrl(host: string, port: number, path: string): string {
  return `http://${host}:${port}${path}`;
}
