import type { FrameRequest, MenuView, PageRequest, PopupRequest, PopupState, TabMessage } from "../shared/messages.ts";
import { parseSiteUrl, siteKey } from "../shared/site/site.ts";
import { scheduleClipboardClear, startLifecycle } from "./lifecycle.ts";
import * as prompts from "./prompts.ts";
import * as vault from "./vault.ts";

interface MenuSession {
  tabId: number;
  frameId: number;
  url: string;
  newPassword: boolean;
}

type Reply = (response?: unknown) => void;

const menus = new Map<string, MenuSession>();
const extensionPage = (page: string) => chrome.runtime.getURL(page);

function isExtensionPage(sender: chrome.runtime.MessageSender, page: string): boolean {
  return sender.id === chrome.runtime.id && typeof sender.url === "string" && sender.url.split(/[?#]/)[0] === extensionPage(page);
}

function pageFrame(sender: chrome.runtime.MessageSender): { tabId: number; frameId: number; url: string; topUrl: string } | null {
  const url = sender.url;
  const tab = sender.tab;
  if (sender.id !== chrome.runtime.id || !url || !tab?.id || tab.id < 0 || sender.frameId === undefined || !tab.url) return null;
  if (url.startsWith(extensionPage(""))) return null;
  return { tabId: tab.id, frameId: sender.frameId, url, topUrl: tab.url };
}

function sameSite(a: string, b: string): boolean {
  const left = parseSiteUrl(a);
  const right = parseSiteUrl(b);
  return Boolean(left && right && left.scheme === right.scheme && siteKey(left.host) === siteKey(right.host));
}

async function activeTab(): Promise<chrome.tabs.Tab | undefined> {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  return tab;
}

async function sendFill(tabId: number, frameId: number, message: TabMessage): Promise<boolean> {
  try {
    return Boolean(await chrome.tabs.sendMessage(tabId, message, { frameId }));
  } catch {
    if (frameId !== 0) return false;
    await chrome.scripting.executeScript({ target: { tabId, frameIds: [0] }, files: ["content.js"] });
    return Boolean(await chrome.tabs.sendMessage(tabId, message, { frameId }));
  }
}

async function fillFromPopup(vaultId: string, id: string): Promise<boolean> {
  const tab = await activeTab();
  if (!tab?.id || !tab.url) return false;
  const entry = vault.find(vaultId, id, tab.url);
  if (!entry?.fills) return false;
  return sendFill(tab.id, 0, {
    kind: "fill",
    origin: new URL(tab.url).origin,
    username: entry.username,
    password: entry.hasPassword ? vault.reveal(vaultId, id, "password") : null,
    fromMenu: false,
  });
}

async function popupState(): Promise<PopupState> {
  const tab = await activeTab();
  return {
    hasVault: vault.isUnlocked() || (await vault.hasVault()),
    unlocked: vault.isUnlocked(),
    pending: tab?.id ? prompts.lockedFor(tab.id) : null,
  };
}

async function onPopup(request: PopupRequest): Promise<unknown> {
  switch (request.kind) {
    case "popup:state":
      return popupState();
    case "popup:unlock": {
      const ok = await vault.unlock(request.password);
      if (ok) await prompts.afterUnlock();
      return ok;
    }
    case "popup:lock":
      vault.lock();
      return true;
    case "generate":
      return vault.generate(request.options);
  }
  if (!vault.isUnlocked()) return { locked: true };
  const tab = await activeTab();
  const pageUrl = tab?.url ?? null;
  switch (request.kind) {
    case "popup:list": {
      const query = request.query.trim().toLowerCase();
      const items = vault
        .candidates(pageUrl)
        .filter((entry) => !request.vault || entry.vault === request.vault)
        .filter((entry) => !query || [entry.title, entry.username, entry.host].some((text) => text?.toLowerCase().includes(query)));
      const site = pageUrl ? parseSiteUrl(pageUrl) : null;
      return { host: site?.host ?? null, items, vaults: vault.vaults() };
    }
    case "popup:detail":
      return { host: pageUrl ? (parseSiteUrl(pageUrl)?.host ?? null) : null, detail: vault.detail(request.vault, request.id, pageUrl) };
    case "popup:reveal":
      return vault.reveal(request.vault, request.id, request.field);
    case "popup:totp":
      return vault.totp(request.vault, request.id);
    case "popup:copied":
      scheduleClipboardClear();
      return true;
    case "popup:fill":
      return fillFromPopup(request.vault, request.id);
  }
}

function onPage(request: PageRequest, frame: NonNullable<ReturnType<typeof pageFrame>>): unknown {
  const trusted = frame.frameId === 0 || sameSite(frame.url, frame.topUrl);
  switch (request.kind) {
    case "page:hello":
      return { menus: trusted, prompt: frame.frameId === 0 ? prompts.forTab(frame.tabId, frame.url) : null };
    case "page:menu": {
      if (!trusted) return null;
      const key = prompts.token();
      for (const [old, session] of menus) if (session.tabId === frame.tabId) menus.delete(old);
      menus.set(key, { tabId: frame.tabId, frameId: frame.frameId, url: frame.url, newPassword: request.newPassword });
      return key;
    }
    case "page:submitted": {
      if (!trusted || typeof request.username !== "string" || typeof request.password !== "string") return null;
      const key = prompts.capture(frame.tabId, frame.url, request.username.slice(0, 4096), request.password.slice(0, 4096));
      if (key)
        void chrome.tabs
          .sendMessage(frame.tabId, { kind: "prompt:show", token: key } satisfies TabMessage, { frameId: 0 })
          .catch(() => undefined);
      return Boolean(key);
    }
  }
}

function menuView(session: MenuSession): MenuView {
  const host = parseSiteUrl(session.url)?.host ?? "";
  if (!vault.isUnlocked()) return { state: "locked", host, items: [] };
  if (session.newPassword) return { state: "new-password", host, items: [] };
  const items = vault
    .candidates(session.url)
    .filter((entry) => entry.fills)
    .slice(0, 5)
    .map(({ id, vault: vaultId, title, username }) => ({ id: `${vaultId}:${id}`, title, username }));
  return { state: items.length ? "matches" : "none", host, items };
}

async function onFrame(request: FrameRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const tabId = sender.tab?.id;
  if (tabId === undefined) return null;
  if (request.kind === "generate") return vault.generate(request.options);
  if (request.kind === "frame:open-popup") {
    await chrome.action.openPopup().catch(() => undefined);
    return true;
  }
  if (isExtensionPage(sender, "inline-menu.html")) {
    const session = menus.get(request.token);
    if (!session || session.tabId !== tabId) return null;
    switch (request.kind) {
      case "menu:init":
        return menuView(session);
      case "menu:close":
        menus.delete(request.token);
        await chrome.tabs.sendMessage(tabId, { kind: "menu:close", refocus: request.refocus } satisfies TabMessage, {
          frameId: session.frameId,
        });
        return true;
      case "menu:pick": {
        const [vaultId, id] = request.id.split(":");
        const entry = vault.isUnlocked() ? vault.find(vaultId, id, session.url) : undefined;
        if (!entry?.fills) return false;
        menus.delete(request.token);
        return sendFill(tabId, session.frameId, {
          kind: "fill",
          origin: new URL(session.url).origin,
          username: entry.username,
          password: entry.hasPassword ? vault.reveal(vaultId, id, "password") : null,
          fromMenu: true,
        });
      }
      case "menu:use":
        if (!session.newPassword || typeof request.password !== "string") return false;
        menus.delete(request.token);
        return sendFill(tabId, session.frameId, {
          kind: "fill",
          origin: new URL(session.url).origin,
          username: null,
          password: request.password,
          fromMenu: true,
        });
    }
    return null;
  }
  if (isExtensionPage(sender, "save-prompt.html")) {
    switch (request.kind) {
      case "prompt:init":
        return prompts.view(request.token, tabId);
      case "prompt:save":
        return prompts.save(request.token, tabId, String(request.title).slice(0, 256), String(request.vault));
      case "prompt:update":
        return prompts.update(request.token, tabId);
      case "prompt:undo":
        return prompts.undo(request.token, tabId);
      case "prompt:dismiss":
        if (prompts.view(request.token, tabId)) prompts.drop(request.token);
        return true;
    }
  }
  return null;
}

function route(message: unknown, sender: chrome.runtime.MessageSender): Promise<unknown> | unknown {
  if (!message || typeof message !== "object" || typeof (message as { kind?: unknown }).kind !== "string") return null;
  const frame = pageFrame(sender);
  if (frame) return onPage(message as PageRequest, frame);
  if (isExtensionPage(sender, "popup.html")) return onPopup(message as PopupRequest);
  if (isExtensionPage(sender, "inline-menu.html") || isExtensionPage(sender, "save-prompt.html"))
    return onFrame(message as FrameRequest, sender);
  return null;
}

chrome.runtime.onMessage.addListener((message, sender, reply: Reply) => {
  Promise.resolve()
    .then(() => route(message, sender))
    .then(reply, () => reply(null));
  return true;
});

chrome.runtime.onConnect.addListener((port) => {
  const sender = port.sender;
  if (!sender) return port.disconnect();
  if (port.name === "popup" && isExtensionPage(sender, "popup.html")) {
    port.onDisconnect.addListener(() => {
      if (!vault.isUnlocked()) prompts.dropLocked();
    });
    return;
  }
  if (port.name.startsWith("prompt:") && isExtensionPage(sender, "save-prompt.html") && sender.tab?.id !== undefined) {
    const key = port.name.slice("prompt:".length);
    if (prompts.view(key, sender.tab.id)) return prompts.attach(port, key);
  }
  port.disconnect();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  for (const [key, session] of menus) if (session.tabId === tabId) menus.delete(key);
});

vault.onLockChange((unlocked) => {
  if (!unlocked) {
    prompts.dropAll();
    menus.clear();
  }
});

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason === "install" && !(await vault.hasVault())) await chrome.tabs.create({ url: "setup.html" });
});

startLifecycle();
