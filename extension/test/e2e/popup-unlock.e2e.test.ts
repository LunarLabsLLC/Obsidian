import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { bounded, chromiumDriver, type Driver, type Frame, firefoxDriver, scratch, type Tab } from "./browsers.ts";
import { PASSWORD, vaultBytes } from "./fixture.ts";
import { serve } from "./server.ts";

const dist = join(import.meta.dir, "../../dist");
const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
const server = serve();
const CALL_MS = 5000;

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

interface Target {
  type: string;
  url: string;
  webSocketDebuggerUrl: string;
}

async function attach(target: Target) {
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  const replies = new Map<number, (reply: { result?: { result?: { value?: unknown } } }) => void>();
  let last = 0;
  socket.onmessage = (event) => {
    const reply = JSON.parse(String(event.data));
    replies.get(reply.id)?.(reply);
  };
  await bounded(
    new Promise((resolve, reject) => Object.assign(socket, { onopen: resolve, onerror: reject })),
    "open the protocol socket",
    CALL_MS,
  );
  const send = (method: string, params: object = {}) =>
    bounded(
      new Promise<{ result?: { result?: { value?: unknown } } }>((resolve) => {
        replies.set(++last, resolve);
        socket.send(JSON.stringify({ id: last, method, params }));
      }),
      method,
      CALL_MS,
    );
  return {
    send,
    read: async <T>(expression: string) =>
      (await send("Runtime.evaluate", { expression, returnByValue: true, awaitPromise: true })).result?.result?.value as T,
    close: () => socket.close(),
  };
}

const title = (prompt: Frame) => prompt.evaluate<string>("document.getElementById('title').textContent");
const focused = (prompt: Frame) => prompt.evaluate<string>("document.activeElement.id || document.activeElement.localName");

async function addVault(driver: Driver, dir: string): Promise<void> {
  const setup = await driver.extension("setup.html");
  await setup.waitForSelector("#choose");
  await setup.upload("#file", join(dir, "vault.obsidian"));
  await setup.waitForSelector(".status--success");
  await setup.close();
}

async function lockedPrompt(driver: Driver, host: string): Promise<{ page: Tab; prompt: Frame }> {
  const page = await driver.open(`http://${host}:${server.port}/login`);
  await page.typeInto("#u", `sam@${host}`);
  await page.typeInto("#p", "e2e-Popup-pw-23!");
  await page.click("#go");
  await page.waitForSelector("#welcome");
  const prompt = await page.frame("save-prompt.html");
  await prompt.waitForSelector("#title");
  expect(await title(prompt)).toBe("Unlock to save this login");
  await sleep(600);
  return { page, prompt };
}

describe.skipIf(!(process.env.BROWSERS ?? "chromium").includes("chromium"))("the toolbar popup after unlock (chromium)", () => {
  let driver: Driver;
  let port: string;

  const targets = async () =>
    (await bounded(fetch(`http://127.0.0.1:${port}/json/list`), "list targets", CALL_MS)).json() as Promise<Target[]>;
  const popupTarget = async () => (await targets()).find((target) => target.url.endsWith("/popup.html"));

  async function unlockIn(target: Target): Promise<void> {
    const popup = await attach(target);
    expect(
      await until(
        () => popup.read<boolean>("Boolean(document.getElementById('pw'))"),
        (ready) => ready,
      ),
    ).toBe(true);
    await popup.read("document.getElementById('pw').focus()");
    await popup.send("Input.insertText", { text: PASSWORD });
    await popup.send("Input.dispatchKeyEvent", { type: "keyDown", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13, text: "\r" });
    await popup
      .send("Input.dispatchKeyEvent", { type: "keyUp", key: "Enter", code: "Enter", windowsVirtualKeyCode: 13 })
      .catch(() => undefined);
    popup.close();
  }

  async function lock(): Promise<void> {
    const popup = await driver.extension("popup.html");
    await popup.waitForSelector("button[aria-label=Lock]");
    await popup.click("button[aria-label=Lock]");
    await popup.waitForSelector("#pw");
    await popup.close();
  }

  async function unlockFromPrompt(prompt: Frame): Promise<void> {
    await prompt.click(".btn--primary");
    const popup = await until(popupTarget, Boolean);
    if (!popup) throw new Error("the toolbar popup did not open");
    await unlockIn(popup);
    expect(await until(popupTarget, (open) => !open)).toBeUndefined();
    expect(
      await until(
        () => title(prompt),
        (text) => text === "Save this login?",
      ),
    ).toBe("Save this login?");
  }

  beforeAll(async () => {
    const dir = scratch("popup-unlock");
    writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
    driver = await chromiumDriver(dir, join(dist, "chromium"), ["--remote-debugging-port=0"]);
    port = readFileSync(join(dir, "profile/DevToolsActivePort"), "utf8").split("\n")[0];
    await addVault(driver, dir);
  }, 240000);

  afterAll(async () => {
    await driver?.close();
  });

  test("opened by Unlock to save, the popup closes itself after unlock and focus returns to the prompt's title", async () => {
    const { page, prompt } = await lockedPrompt(driver, "new.example");
    await unlockFromPrompt(prompt);
    expect(await focused(prompt)).toBe("body");
    await page.front();
    expect(
      await until(
        () => focused(prompt),
        (id) => id === "title",
      ),
    ).toBe("title");
    await page.press("Enter");
    await sleep(400);
    expect(await title(prompt)).toBe("Save this login?");
    await page.close();
  });

  test("a control the person clicks when the window is back keeps the focus", async () => {
    await lock();
    const { page, prompt } = await lockedPrompt(driver, "save.example");
    await unlockFromPrompt(prompt);
    await prompt.click("#username");
    await sleep(200);
    expect(await focused(prompt)).toBe("username");
    await page.close();
  });

  test("opened from the toolbar with a login waiting, the popup stays open after unlock and says the page now asks", async () => {
    await lock();
    const { page, prompt } = await lockedPrompt(driver, "bank-example.test");
    const worker = (await targets()).find((target) => target.type === "service_worker");
    if (!worker) throw new Error("no service worker target");
    const background = await attach(worker);
    await background.read("chrome.action.openPopup()");
    background.close();
    const popup = await until(popupTarget, Boolean);
    if (!popup) throw new Error("the toolbar popup did not open");
    await unlockIn(popup);
    expect(
      await until(
        () => title(prompt),
        (text) => text === "Save this login?",
      ),
    ).toBe("Save this login?");
    await sleep(1000);
    const open = await popupTarget();
    if (!open) throw new Error("the toolbar popup closed");
    const still = await attach(open);
    expect(await still.read<string>("document.querySelector('.popup__notice')?.textContent ?? ''")).toBe(
      "The login for bank-example.test is not saved yet. The page now asks whether to save it.",
    );
    await still.read("window.close()").catch(() => undefined);
    still.close();
    await page.close();
  });

  test("#377: with a login waiting, the popup says its sentence once and the countdown is outside every live region", async () => {
    await lock();
    const { page, prompt } = await lockedPrompt(driver, "sso.example");
    await prompt.click(".btn--primary");
    const target = await until(popupTarget, Boolean);
    if (!target) throw new Error("the toolbar popup did not open");
    const popup = await attach(target);
    const read = () =>
      popup.read<{ time: string; said: string; live: boolean; banner: string } | null>(
        `(() => { const timer = document.querySelector("[role=timer]"); return timer ? { time: timer.textContent, said: document.getElementById("live")?.textContent ?? "", live: Boolean(timer.closest("[role=status], [role=alert], [role=log], [aria-live]")), banner: timer.closest(".banner").textContent } : null; })()`,
      );
    const first = await until(read, (view) => Boolean(view?.said));
    if (!first) throw new Error("the popup shows no countdown");
    expect(first.live).toBe(false);
    expect(first.banner).toBe(
      `A login for sso.example is waiting. Nothing is saved until you confirm it on the page. It is held in memory for ${first.time} more and dropped if you close this popup.`,
    );
    expect(first.said).toMatch(
      /^A login for sso\.example is waiting\. Nothing is saved until you confirm it on the page\. It is held in memory for 4 minutes \d+ seconds? more and dropped if you close this popup\.$/,
    );
    await sleep(2500);
    const later = await read();
    expect(later?.time).not.toBe(first.time);
    expect(later?.said).toBe(first.said);
    await popup.read("window.close()").catch(() => undefined);
    popup.close();
    await page.close();
  });
});

describe.skipIf(!(process.env.BROWSERS ?? "firefox").includes("firefox"))("the prompt after an unlock in another tab (firefox)", () => {
  let driver: Driver;

  beforeAll(async () => {
    const dir = scratch("popup-unlock-firefox");
    writeFileSync(join(dir, "vault.obsidian"), vaultBytes(Number(server.port)));
    driver = await firefoxDriver(dir, join(dist, "firefox"));
    await addVault(driver, dir);
  }, 240000);

  afterAll(async () => {
    await driver?.close();
  });

  test("a prompt that left the locked state while its tab was away has focus on its title when the tab is back", async () => {
    const { page, prompt } = await lockedPrompt(driver, "new.example");
    await prompt.click("#title");
    expect(
      await until(
        () => focused(prompt),
        (id) => id === "title",
      ),
    ).toBe("title");
    const popup = await driver.extension("popup.html");
    await popup.waitForSelector("#pw");
    await popup.typeInto("#pw", PASSWORD);
    await popup.press("Enter");
    expect(
      await until(
        () => title(prompt),
        (text) => text === "Save this login?",
      ),
    ).toBe("Save this login?");
    expect(await focused(prompt)).toBe("body");
    await page.front();
    expect(
      await until(
        () => focused(prompt),
        (id) => id === "title",
      ),
    ).toBe("title");
    await popup.close();
    await page.close();
  });
});
