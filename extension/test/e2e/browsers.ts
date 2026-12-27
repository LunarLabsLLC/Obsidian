import { mkdirSync, readFileSync, rmSync } from "node:fs";
import { basename, join } from "node:path";
import { type BrowserContext, chromium, type Page as PwPage } from "playwright-core";
import puppeteer, { type Browser as PpBrowser, type Frame as PpFrame, type Page as PpPage } from "puppeteer-core";

export const LONG_HOST = "international-cooperative-banking-association-of-europe-online.example";
export const HOSTS = [
  LONG_HOST,
  "bank.example",
  "login.bank.example",
  "mail.example",
  "new.example",
  "sso.example",
  "evil.test",
  "bank.example.evil.test",
  "bank-example.test",
  "team.example",
  "save.example",
  "crowd.example",
];
const FIREFOX_ID = "extension@obsidian.scala.gg";
const FIREFOX_UUID = "7c0b6a4e-3f0e-4d2b-9a7c-2e5f1d8b4c60";

export interface Frame {
  url(): string;
  evaluate<T>(expression: string): Promise<T>;
  click(selector: string): Promise<void>;
  waitForSelector(selector: string, timeout?: number): Promise<void>;
}

export interface ShadowRect {
  top: number;
  bottom: number;
  left: number;
  right: number;
  text: string;
}

export interface Tab extends Frame {
  goto(url: string): Promise<void>;
  back(): Promise<void>;
  frames(): Frame[];
  frame(part: string, timeout?: number): Promise<Frame>;
  mouseClick(x: number, y: number): Promise<void>;
  mouseDrag(from: { x: number; y: number }, to: { x: number; y: number }): Promise<void>;
  resize(width: number, height: number): Promise<void>;
  typeInto(selector: string, text: string): Promise<void>;
  press(key: string): Promise<void>;
  paste(): Promise<void>;
  selectAll(): Promise<void>;
  upload(selector: string, path: string): Promise<void>;
  shadowRect(host: string, selector: string): Promise<ShadowRect | null>;
  front(): Promise<void>;
  close(): Promise<void>;
}

export interface Driver {
  name: "chromium" | "firefox";
  version: string;
  base: string;
  open(url: string): Promise<Tab>;
  extension(page: string): Promise<Tab>;
  stopWorker?(): Promise<void>;
  close(): Promise<void>;
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const LAUNCH_MS = 90000;
const STEP_MS = 20000;
const LAYOUT_MS = 15000;
const OPEN_MS = 60000;
const READ_MS = 5000;
const WAIT_MS = 10000;

export function bounded<T>(work: Promise<T>, what: string, ms = STEP_MS): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error(`${what} did not finish within ${ms} ms`)), ms);
  });
  return Promise.race([work, limit]).finally(() => clearTimeout(timer));
}

async function reached<T, U extends T>(read: () => Promise<T>, ok: (value: T) => value is U, ms: number, what: () => string): Promise<U> {
  const deadline = Date.now() + ms;
  for (;;) {
    const value = await read();
    if (ok(value)) return value;
    if (Date.now() >= deadline) throw new Error(`${what()} within ${ms} ms`);
    await sleep(100);
  }
}

export async function until<T>(read: () => Promise<T>, ok: (value: T) => boolean, timeout = WAIT_MS): Promise<T> {
  const deadline = Date.now() + timeout;
  let value = await read();
  while (!ok(value) && Date.now() < deadline) {
    await sleep(100);
    value = await read();
  }
  return value;
}

export function filled<T extends { p: string }>(read: () => Promise<T>): Promise<T> {
  return reached(
    read,
    (value): value is T => value.p !== "",
    WAIT_MS,
    () => "nothing was filled",
  );
}

async function laidOut(frame: AnyFrame, selector: string): Promise<void> {
  const deadline = Date.now() + LAYOUT_MS;
  while (!(await bounded(frame.evaluate("innerHeight > 0"), "frame layout"))) {
    if (Date.now() >= deadline) throw new Error(`${selector} sits in a frame that never laid out`);
    await sleep(50);
  }
}

export function scratch(name: string): string {
  const dir = join(import.meta.dir, "../../target/e2e", `${name}-${process.pid}`);
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(join(dir, "home/run"), { recursive: true, mode: 0o700 });
  return dir;
}

const PICK_MS = 3000;

async function armedMenu(menu: Frame): Promise<void> {
  await reached(
    () => menu.evaluate<boolean>(`!document.getElementById("menu")?.hasAttribute("data-settling")`).catch(() => false),
    (ready): ready is true => ready,
    STEP_MS,
    () => "the menu never stopped settling",
  );
}

async function fills(filled: () => Promise<boolean>): Promise<boolean> {
  const deadline = Date.now() + PICK_MS;
  for (;;) {
    if (await filled()) return true;
    if (Date.now() >= deadline) return false;
    await sleep(100);
  }
}

export async function pickFills(
  tab: Tab,
  menu: Frame,
  selector: string,
  filled: () => Promise<boolean>,
  again?: () => Promise<Frame>,
  tries = 3,
): Promise<void> {
  let open = menu;
  for (let attempt = 1; ; attempt++) {
    await armedMenu(open);
    await open.click(selector);
    if (await fills(filled)) return;
    const standing = (await tab.evaluate<number>("document.querySelectorAll('obsidian-menu').length")) > 0;
    const refusal = standing
      ? "the menu is still open, so the frame refused a click on a menu it had just moved"
      : "the menu closed, so the page refused to fill from a menu it had just moved";
    console.log(`pick ${selector} filled nothing and ${refusal} (try ${attempt} of ${tries})`);
    if (attempt >= tries || (!standing && !again)) throw new Error(`the pick filled nothing: ${refusal}`);
    if (!standing && again) open = await again();
  }
}

const IGNORED = "Press ignored. Try again.";

export async function pressPrompt(prompt: Frame, selector: string, tries = 3): Promise<void> {
  const before = await prompt.evaluate<string>("document.getElementById('title').textContent");
  for (let attempt = 1; ; attempt++) {
    await prompt.evaluate("document.querySelector('#refused span')?.setAttribute('data-earlier', '')");
    await prompt.click(selector);
    const answer = await reached(
      () =>
        prompt.evaluate<string>(`(() => {
          const title = document.getElementById("title")?.textContent;
          if (title && title !== ${JSON.stringify(before)}) return title;
          const refusal = document.querySelector(".inpage__refusal");
          const now = document.querySelector("#refused span:not([aria-hidden], [data-earlier])");
          return now && refusal && getComputedStyle(refusal).visibility === "visible" ? refusal.textContent : "";
        })()`),
      (text): text is string => text !== "",
      WAIT_MS,
      () => `the press on ${selector} changed nothing and the prompt did not say why`,
    );
    if (answer !== IGNORED) return;
    console.log(`the prompt answered a press on ${selector} with "${IGNORED}" (try ${attempt} of ${tries})`);
    if (attempt >= tries) throw new Error(`the prompt ignored ${tries} presses on ${selector}`);
    await sleep(600);
  }
}

export function vaultAdded(tab: Tab): Promise<void> {
  return tab.waitForSelector(".status--success", STEP_MS);
}

export function storedPreference<T>(tab: Frame, name: string): Promise<T> {
  return tab.evaluate<T>(`new Promise((resolve, reject) => {
    const open = indexedDB.open("obsidian", 1);
    open.onerror = () => reject(open.error);
    open.onsuccess = () => {
      const db = open.result;
      const tx = db.transaction("store", "readonly");
      const request = tx.objectStore("store").get(${JSON.stringify(name)});
      tx.oncomplete = () => { db.close(); resolve(request.result); };
      tx.onabort = () => { db.close(); reject(tx.error); };
    };
  })`);
}

function profileDir(dir: string, attempt: number): string {
  return attempt === 1 ? `${dir}/profile` : `${dir}/profile-${attempt}`;
}

function isolatedEnv(dir: string): Record<string, string> {
  return {
    PATH: process.env.PATH ?? "/usr/bin",
    HOME: `${dir}/home`,
    XDG_CONFIG_HOME: `${dir}/home/.config`,
    XDG_CACHE_HOME: `${dir}/home/.cache`,
    XDG_DATA_HOME: `${dir}/home/.local/share`,
    XDG_RUNTIME_DIR: `${dir}/home/run`,
    TMPDIR: process.env.TMPDIR ?? "/tmp",
    DBUS_SESSION_BUS_ADDRESS: "unix:path=/dev/null",
    LANG: "C.UTF-8",
    TZ: "Asia/Tokyo",
  };
}

type AnyFrame = {
  url(): string;
  detached?: boolean;
  isDetached?(): boolean;
  evaluate(expression: string): Promise<unknown>;
  click(selector: string): Promise<void>;
  waitForSelector(selector: string, options?: object): Promise<unknown>;
};

const gone = (frame: AnyFrame) => Boolean(frame.detached ?? frame.isDetached?.());

function reads<T>(frame: AnyFrame, expression: string, what: string, fallback: T): Promise<T> {
  if (gone(frame)) return Promise.resolve(fallback);
  try {
    return bounded(frame.evaluate(expression) as Promise<T>, what, READ_MS).catch(() => fallback);
  } catch {
    return Promise.resolve(fallback);
  }
}

function landed(error: unknown): boolean {
  const text = String(error);
  return text.includes("did not finish") || (text.includes("Timeout") && text.includes("performing click action"));
}

type Keys = { press(key: string): Promise<void>; up(key: string): Promise<void> };

async function pressing(keys: Keys, key: string, frames: () => AnyFrame[]): Promise<void> {
  const open = frames().filter((frame) => !gone(frame));
  try {
    await bounded(keys.press(key), `press ${key}`);
  } catch (error) {
    if (!landed(error) || !open.some(gone)) throw error;
    await bounded(keys.up(key), `release ${key}`, READ_MS).catch(() => {});
    console.log(`press ${key} got no answer and a frame that was open is gone, so the key landed`);
  }
}

function wrapFrame(frame: AnyFrame): Frame {
  return {
    url: () => frame.url(),
    evaluate: <T>(expression: string) => bounded(frame.evaluate(expression) as Promise<T>, `evaluate ${expression.slice(0, 60)}`),
    async click(selector) {
      await laidOut(frame, selector);
      try {
        await bounded(frame.click(selector), `click ${selector}`);
      } catch (error) {
        if (!landed(error)) throw error;
        const here = `Boolean(document.querySelector(${JSON.stringify(selector)}))`;
        if (!gone(frame) && (await reads(frame, here, `look for ${selector}`, true))) throw error;
        console.log(`click ${selector} got no answer and its frame or target is gone, so the press landed`);
      }
    },
    async waitForSelector(selector, timeout = 10000) {
      await bounded(frame.waitForSelector(selector, { timeout }), `wait for ${selector}`, timeout + 5000);
    },
  };
}

async function hrefIn(frame: AnyFrame): Promise<string> {
  const url = frame.url();
  return url === "about:blank" ? await reads(frame, "location.href", "frame href", url) : url;
}

const hidden = (frame: AnyFrame) => reads(frame, "document.hidden", "frame hidden", true).then(Boolean);

type Hit = { frame: AnyFrame; href: string };

async function pickFrame(frames: () => AnyFrame[], part: string, timeout: number): Promise<Hit> {
  const deadline = Date.now() + timeout;
  let firstSeen = 0;
  while (Date.now() < deadline) {
    const hits: Hit[] = [];
    for (const frame of frames()) {
      if (gone(frame)) continue;
      const href = await hrefIn(frame);
      if (href.includes(part)) hits.push({ frame, href });
    }
    for (const hit of hits) if (!(await hidden(hit.frame))) return hit;
    const last = hits.at(-1);
    if (last && !firstSeen) firstSeen = Date.now();
    if (last && Date.now() - firstSeen > 2000) return last;
    await sleep(100);
  }
  throw new Error(`no frame matching ${part}: ${frames().map((frame) => frame.url())}`);
}

async function findFrame(frames: () => AnyFrame[], part: string, timeout: number): Promise<Frame> {
  let hit = await pickFrame(frames, part, timeout);
  const on = async <T>(run: (frame: Frame) => Promise<T>): Promise<T> => {
    if (gone(hit.frame)) hit = await pickFrame(frames, part, STEP_MS);
    try {
      return await run(wrapFrame(hit.frame));
    } catch (error) {
      if (!String(error).includes("detached")) throw error;
      hit = await pickFrame(frames, part, STEP_MS);
      return run(wrapFrame(hit.frame));
    }
  };
  return {
    url: () => hit.href,
    evaluate: <T>(expression: string) => on((frame) => frame.evaluate<T>(expression)),
    click: (selector) => on((frame) => frame.click(selector)),
    waitForSelector: (selector, timeout) => on((frame) => frame.waitForSelector(selector, timeout)),
  };
}

async function shadowRect(page: PwPage, host: string, selector: string): Promise<ShadowRect | null> {
  const session = await page.context().newCDPSession(page);
  try {
    const { root } = await session.send("DOM.getDocument");
    const { nodeId } = await session.send("DOM.querySelector", { nodeId: root.nodeId, selector: host });
    const shadow = nodeId ? (await session.send("DOM.describeNode", { nodeId })).node.shadowRoots?.[0] : undefined;
    if (!shadow) return null;
    const { object } = await session.send("DOM.resolveNode", { backendNodeId: shadow.backendNodeId });
    const { result } = await session.send("Runtime.callFunctionOn", {
      objectId: object.objectId,
      functionDeclaration:
        "function (selector) { const el = this.querySelector(selector); if (!el) return null; const r = el.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, left: r.left, right: r.right, text: el.textContent }; }",
      arguments: [{ value: selector }],
      returnByValue: true,
    });
    return (result.value as ShadowRect | undefined) ?? null;
  } finally {
    await session.detach();
  }
}

function pwTab(page: PwPage): Tab {
  return {
    ...wrapFrame(page.mainFrame() as unknown as AnyFrame),
    async goto(url) {
      await bounded(page.goto(url), `goto ${url}`);
    },
    async back() {
      await bounded(page.evaluate("setTimeout(() => history.back(), 0)"), "back");
    },
    frames: () => page.frames().map((frame) => wrapFrame(frame as unknown as AnyFrame)),
    frame: (part, timeout = 10000) => findFrame(() => page.frames() as unknown as AnyFrame[], part, timeout),
    mouseClick: (x, y) => bounded(page.mouse.click(x, y), "mouse click"),
    async mouseDrag(from, to) {
      await bounded(
        (async () => {
          await page.mouse.move(from.x, from.y);
          await page.mouse.down();
          for (let step = 1; step <= 10; step++)
            await page.mouse.move(from.x + ((to.x - from.x) * step) / 10, from.y + ((to.y - from.y) * step) / 10);
          await page.mouse.up();
        })(),
        "mouse drag",
      );
    },
    resize: (width, height) => bounded(page.setViewportSize({ width, height }), "resize"),
    async typeInto(selector, text) {
      await bounded(
        page.focus(selector).then(() => page.keyboard.type(text)),
        `type into ${selector}`,
      );
    },
    press: (key) => pressing(page.keyboard as unknown as Keys, key, () => page.frames() as unknown as AnyFrame[]),
    paste: () => bounded(page.keyboard.press("Control+V"), "paste"),
    selectAll: () => bounded(page.keyboard.press("Control+A"), "select all"),
    upload: (selector, path) => bounded(page.setInputFiles(selector, path), "upload"),
    shadowRect: (host, selector) => bounded(shadowRect(page, host, selector), `read ${selector} in ${host}`),
    front: () => bounded(page.bringToFront(), "bring to front"),
    close: () => bounded(page.close(), "close page"),
  };
}

function ppTab(page: PpPage): Tab {
  return {
    ...wrapFrame(page.mainFrame() as unknown as AnyFrame),
    async goto(url) {
      await bounded(page.goto(url), `goto ${url}`);
    },
    async back() {
      await bounded(page.evaluate("setTimeout(() => history.back(), 0)"), "back");
    },
    frames: () => page.frames().map((frame: PpFrame) => wrapFrame(frame as unknown as AnyFrame)),
    frame: (part, timeout = 10000) => findFrame(() => page.frames() as unknown as AnyFrame[], part, timeout),
    mouseClick: (x, y) => bounded(page.mouse.click(x, y), "mouse click"),
    async mouseDrag(from, to) {
      await bounded(
        (async () => {
          await page.mouse.move(from.x, from.y);
          await page.mouse.down();
          for (let step = 1; step <= 10; step++)
            await page.mouse.move(from.x + ((to.x - from.x) * step) / 10, from.y + ((to.y - from.y) * step) / 10);
          await page.mouse.up();
        })(),
        "mouse drag",
      );
    },
    resize: (width, height) => bounded(page.setViewport({ width, height }), "resize"),
    async typeInto(selector, text) {
      await bounded(
        page.focus(selector).then(() => page.keyboard.type(text)),
        `type into ${selector}`,
      );
    },
    press: (key) => pressing(page.keyboard as unknown as Keys, key, () => page.frames() as unknown as AnyFrame[]),
    async paste() {
      await bounded(
        (async () => {
          await page.keyboard.down("Control");
          await page.keyboard.press("v");
          await page.keyboard.up("Control");
        })(),
        "paste",
      );
    },
    async selectAll() {
      await bounded(
        (async () => {
          await page.keyboard.down("Control");
          await page.keyboard.press("a");
          await page.keyboard.up("Control");
        })(),
        "select all",
      );
    },
    async upload(selector, path) {
      const data = readFileSync(path).toString("base64");
      await page.evaluate(
        `(() => { const bytes = Uint8Array.from(atob(${JSON.stringify(data)}), (c) => c.charCodeAt(0)); const input = document.querySelector(${JSON.stringify(selector)}); const files = new DataTransfer(); files.items.add(new File([bytes], ${JSON.stringify(basename(path))})); input.files = files.files; input.dispatchEvent(new Event("change", { bubbles: true })); })()`,
      );
    },
    shadowRect: () => Promise.reject(new Error("a closed shadow root is read over the DevTools protocol, which this Firefox driver lacks")),
    front: () => bounded(page.bringToFront(), "bring to front"),
    close: () => bounded(page.close(), "close page"),
  };
}

async function rendered(tab: Tab): Promise<Tab> {
  await tab.waitForSelector("main:not(:empty)", OPEN_MS);
  return tab;
}

function launchChromium(dir: string, attempt: number, extension: string, args: string[]): Promise<BrowserContext> {
  return chromium.launchPersistentContext(profileDir(dir, attempt), {
    executablePath: process.env.CHROMIUM_PATH ?? "/usr/bin/chromium",
    headless: false,
    args: [
      "--headless=new",
      "--no-first-run",
      "--disable-dev-shm-usage",
      "--password-store=basic",
      "--use-mock-keychain",
      "--disable-features=DisableLoadExtensionCommandLineSwitch,HttpsUpgrades,HttpsFirstBalancedModeAutoEnable",
      `--host-resolver-rules=${HOSTS.map((host) => `MAP ${host} 127.0.0.1`).join(",")}`,
      `--disable-extensions-except=${extension}`,
      `--load-extension=${extension}`,
      ...args,
    ],
    ignoreDefaultArgs: ["--disable-extensions", "--headless"],
    env: isolatedEnv(dir),
    timeout: LAUNCH_MS,
  });
}

export async function chromiumDriver(dir: string, extension: string, args: string[] = []): Promise<Driver> {
  const context: BrowserContext = await launchChromium(dir, 1, extension, args).catch((error) => {
    console.error(`chromium did not start, retrying on a fresh profile: ${error}`);
    return launchChromium(dir, 2, extension, args);
  });
  const worker = context.serviceWorkers()[0] ?? (await context.waitForEvent("serviceworker"));
  const base = `chrome-extension://${new URL(worker.url()).host}`;
  for (const page of context.pages()) if (page.url().startsWith(base)) await page.close();
  return {
    name: "chromium",
    version: context.browser()?.version() ?? "unknown",
    base,
    async open(url) {
      const page = await bounded(context.newPage(), "new page");
      await bounded(page.goto(url), `goto ${url}`);
      return pwTab(page);
    },
    async extension(page) {
      const tab = await bounded(context.newPage(), "new page");
      await bounded(tab.goto(`${base}/${page}`), `goto ${page}`);
      return rendered(pwTab(tab));
    },
    async stopWorker() {
      const page = context.pages()[0] ?? (await context.newPage());
      const session = await context.newCDPSession(page);
      await session.send("ServiceWorker.enable");
      await session.send("ServiceWorker.stopAllWorkers");
      await session.detach();
    },
    close: () => bounded(context.close(), "close browser").catch(() => undefined),
  };
}

async function hrefOf(page: PpPage): Promise<string> {
  const read = (await bounded(page.evaluate("location.href"), "page href", 5000).catch(() => "")) as string;
  return read || page.url();
}

function launchFirefox(dir: string, attempt: number): Promise<PpBrowser> {
  mkdirSync(profileDir(dir, attempt), { recursive: true });
  return puppeteer.launch({
    browser: "firefox",
    executablePath: process.env.FIREFOX_PATH ?? "/usr/bin/firefox",
    headless: true,
    timeout: LAUNCH_MS,
    userDataDir: profileDir(dir, attempt),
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
}

export async function firefoxDriver(dir: string, extension: string): Promise<Driver> {
  const browser = await launchFirefox(dir, 1).catch((error) => {
    console.error(`firefox did not start, retrying on a fresh profile: ${error}`);
    return launchFirefox(dir, 2);
  });
  await browser.installExtension(extension);
  const base = `moz-extension://${FIREFOX_UUID}`;
  let seen: string[] = [];
  const opener = await reached(
    async () => {
      seen = [];
      let found: PpPage | undefined;
      for (const page of await browser.pages()) {
        const href = await hrefOf(page);
        seen.push(href);
        if (href.startsWith(`${base}/setup.html`)) found = page;
      }
      return found;
    },
    (page): page is PpPage => page !== undefined,
    OPEN_MS,
    () => `the extension did not open its setup page, tabs: ${seen.join(", ")}`,
  );
  return {
    name: "firefox",
    version: await browser.version(),
    base,
    async open(url) {
      const page = await bounded(browser.newPage(), "new page");
      await bounded(page.goto(url), `goto ${url}`);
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
      const wanted = `${base}/${page.split("?")[0]}`;
      let href = "";
      await reached(
        async () => (href = await hrefOf(tab)),
        (at): at is string => at.startsWith(wanted),
        OPEN_MS,
        () => `the ${page} tab stayed on ${href} instead of ${wanted}`,
      );
      return rendered(ppTab(tab));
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
