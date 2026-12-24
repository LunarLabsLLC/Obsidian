import {
  COVERED,
  type DetailResponse,
  type FrameRequest,
  type ListResponse,
  type MenuView,
  type Notice,
  type PageRequest,
  type PopupRequest,
  type PopupState,
  type SettingsRequest,
  type SettingsState,
  type SetupRequest,
  type TabMessage,
} from "../shared/messages.ts";
import { parseSiteUrl, siteKey } from "../shared/site/site.ts";
import { readPreference, readSecretKey, readStore, writePreference } from "../shared/store.ts";
import * as deletion from "./deletion.ts";
import { chooseFillFrame, type FrameProbe } from "./frames.ts";
import { refreshIcon, scheduleClipboardClear, startLifecycle, vaultAdded } from "./lifecycle.ts";
import * as passkey from "./passkey.ts";
import * as prompts from "./prompts.ts";
import * as settings from "./settings.ts";
import * as vault from "./vault.ts";

interface MenuSession {
  tabId: number;
  frameId: number;
  url: string;
  newPassword: boolean;
}

type Reply = (response?: unknown) => void;

const FRAME_LIMIT = 50;
const menus = new Map<string, MenuSession>();
const subframes = new Map<number, Set<number>>();
const menuPorts = new Map<string, chrome.runtime.Port>();
let notice: { notice: Notice; undo: (() => Promise<boolean>) | null } | null = null;
let openTarget: { vault: string; id: string } | null = null;
let popupForPrompt = false;
const extensionPage = (page: string) => chrome.runtime.getURL(page);

function isExtensionPage(sender: chrome.runtime.MessageSender, page: string): boolean {
  return sender.id === chrome.runtime.id && typeof sender.url === "string" && sender.url.split(/[?#]/)[0] === extensionPage(page);
}

function promptShown(tabId: number, key: string): Promise<boolean> {
  return chrome.tabs.sendMessage(tabId, { kind: "prompt:shown", token: key } satisfies TabMessage, { frameId: 0 }).then(
    (shown) => shown === true,
    () => false,
  );
}

function frameOf(sender: chrome.runtime.MessageSender): string {
  return `${sender.documentId ?? ""}/${sender.frameId ?? ""}`;
}

function pageFrame(
  sender: chrome.runtime.MessageSender,
): { tabId: number; frameId: number; document: string; origin: string; url: string; topUrl: string } | null {
  const url = sender.url;
  const tab = sender.tab;
  if (sender.id !== chrome.runtime.id || !url || !tab?.id || tab.id < 0 || sender.frameId === undefined || !tab.url) return null;
  if (url.startsWith(extensionPage(""))) return null;
  if (!sender.origin || sender.origin === "null" || sender.origin !== new URL(url).origin) return null;
  return { tabId: tab.id, frameId: sender.frameId, document: sender.documentId ?? "", origin: sender.origin, url, topUrl: tab.url };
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

function trackFrame(tabId: number, frameId: number): void {
  if (frameId === 0) return;
  const known = subframes.get(tabId) ?? new Set<number>();
  if (known.size >= FRAME_LIMIT) known.clear();
  known.add(frameId);
  subframes.set(tabId, known);
}

async function probeFrame(tabId: number, frameId: number): Promise<FrameProbe | null> {
  const reply = (await chrome.tabs
    .sendMessage(tabId, { kind: "probe" } satisfies TabMessage, { frameId })
    .catch(() => null)) as Partial<FrameProbe> | null;
  if (!reply || typeof reply.doc !== "string" || typeof reply.origin !== "string") return null;
  return { frameId, doc: reply.doc, origin: reply.origin, chain: reply.chain === true, password: reply.password === true };
}

async function frameTarget(tabId: number, origin: string): Promise<FrameProbe | null> {
  const known = [...(subframes.get(tabId) ?? [])];
  if (!known.length) return null;
  const [top, ...frames] = await Promise.all([0, ...known].map((frameId) => probeFrame(tabId, frameId)));
  return chooseFillFrame(
    origin,
    top,
    frames.filter((frame): frame is FrameProbe => frame !== null),
  );
}

async function fillFromPopup(vaultId: string, id: string): Promise<boolean> {
  const tab = await activeTab();
  if (!tab?.id || !tab.url) return false;
  const origin = new URL(tab.url).origin;
  const target = await frameTarget(tab.id, origin);
  const entry = vault.isUnlocked() ? vault.find(vaultId, id, tab.url) : undefined;
  if (!entry?.fills) return false;
  const filled = sendFill(tab.id, target?.frameId ?? 0, {
    kind: "fill",
    origin,
    doc: target?.doc ?? null,
    username: entry.username,
    password: entry.hasPassword ? vault.reveal(vaultId, id, "password") : null,
    fromMenu: false,
  });
  return vault.recordUse(vaultId, id, filled);
}

async function popupState(): Promise<PopupState> {
  const tab = await activeTab();
  const unreadable = !vault.isUnlocked() && (await vault.unreadable());
  return {
    hasVault: vault.isUnlocked() || (await vault.hasVault()),
    unlocked: vault.isUnlocked(),
    unreadable,
    needsSecretKey: !vault.isUnlocked() && !unreadable && (await vault.needsSecretKey()),
    pending: tab?.id ? prompts.lockedFor(tab.id) : null,
    open: vault.isUnlocked() ? openTarget : null,
    server: null,
    deletion: null,
    accountGone: false,
    ...(vault.isUnlocked()
      ? await deletion.readAccountDeletion().then(({ server, deletion, accountGone }) => ({ server, deletion, accountGone }))
      : {}),
  };
}

async function neverSite(pageUrl: string | null): Promise<string | null> {
  const page = pageUrl ? parseSiteUrl(pageUrl) : null;
  const site = page ? siteKey(page.host) : null;
  return site && (await settings.isNever(site)) ? site : null;
}

function text(value: unknown, max: number): string {
  return typeof value === "string" ? value.trim().slice(0, max) : "";
}

async function addFromPopup(request: Extract<PopupRequest, { kind: "popup:add" }>): Promise<boolean> {
  const password = typeof request.password === "string" ? request.password.slice(0, 4096) : "";
  const typed = text(request.url, 2048);
  const site = typed ? parseSiteUrl(typed) : null;
  const vaultId = text(request.vault, 64);
  if (!password || (typed && !site) || !vault.vaults().some((info) => info.id === vaultId)) return false;
  const url = site ? (/^[a-z][a-z0-9+.-]*:/i.test(typed) ? typed : `https://${typed}`) : "";
  const username = text(request.username, 4096);
  const title = text(request.title, 256) || site?.host || username || "Login";
  const id = await vault.addLogin(vaultId, title, username, password, url);
  notice = {
    notice: {
      kind: "saved",
      host: site?.host ?? title,
      port: site?.port || null,
      address: Boolean(site),
      vault: vault.vaults().find((info) => info.id === vaultId)?.name ?? "",
    },
    undo: async () => {
      await vault.trash(vaultId, id);
      return true;
    },
  };
  return true;
}

function detailResponse(vaultId: string, id: string, pageUrl: string | null): DetailResponse {
  const site = pageUrl ? parseSiteUrl(pageUrl) : null;
  return { host: site?.host ?? null, scheme: site?.scheme ?? null, port: site?.port || null, detail: vault.detail(vaultId, id, pageUrl) };
}

async function onPopup(request: PopupRequest): Promise<unknown> {
  switch (request.kind) {
    case "popup:state":
      return popupState();
    case "popup:unlock": {
      const result = await vault.unlock(request.password);
      if (result !== "unlocked") return { result, close: false };
      const tab = await activeTab();
      if (!vault.isUnlocked()) return { result: "cancelled", close: false };
      const waiting = prompts.afterUnlock(tab?.id);
      notice = waiting ? { notice: waiting, undo: null } : null;
      return { result, close: popupForPrompt };
    }
    case "popup:lock":
      vault.lock();
      return true;
    case "popup:deletion-status":
      return deletion.readAccountDeletion();
    case "popup:deletion-cancel":
      try {
        return await deletion.cancelDeletion();
      } catch (error) {
        const code = error && typeof error === "object" && "code" in error ? String((error as { code: string }).code) : "invalid";
        return { error: code };
      }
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
      const never = await neverSite(pageUrl);
      return {
        host: site?.host ?? null,
        scheme: site?.scheme ?? null,
        port: site?.port || null,
        items,
        vaults: vault.vaults(),
        recent: vault.recent(),
        notice: notice?.notice ?? (tab?.id !== undefined ? prompts.noticeFor(tab.id)?.notice : null) ?? null,
        never,
        missed: Boolean(tab?.id && pageUrl && !never && (await settings.settings()).offer && prompts.missedOn(tab.id, pageUrl)),
      } satisfies ListResponse;
    }
    case "popup:detail":
      if (openTarget?.vault === request.vault && openTarget.id === request.id) openTarget = null;
      return detailResponse(request.vault, request.id, pageUrl);
    case "popup:reveal":
      return vault.reveal(request.vault, request.id, request.field);
    case "popup:totp":
      return vault.totp(request.vault, request.id);
    case "popup:copied": {
      const [seconds] = await Promise.all([
        scheduleClipboardClear(),
        typeof request.vault === "string" && typeof request.id === "string" ? vault.recordUse(request.vault, request.id) : undefined,
      ]);
      return seconds;
    }
    case "popup:fill":
      return fillFromPopup(request.vault, request.id);
    case "popup:exact":
      await vault.setExact(request.vault, request.id, Boolean(request.exact));
      return detailResponse(request.vault, request.id, pageUrl);
    case "popup:add":
      return addFromPopup(request);
    case "popup:undo": {
      const undo = notice?.undo;
      notice = null;
      if (undo) return undo();
      const tabId = tab?.id;
      const held = tabId === undefined ? null : prompts.noticeFor(tabId);
      return held && tabId !== undefined ? prompts.undo(held.key, tabId) : false;
    }
    case "popup:ask-again": {
      const site = await neverSite(pageUrl);
      if (site) await settings.removeNever(site);
      return Boolean(site);
    }
  }
}

async function onPage(
  request: PageRequest,
  frame: NonNullable<ReturnType<typeof pageFrame>>,
  sender: chrome.runtime.MessageSender,
): Promise<unknown> {
  const trusted = frame.frameId === 0 || sameSite(frame.url, frame.topUrl);
  switch (request.kind) {
    case "page:hello":
      if (request.chain === true) trackFrame(frame.tabId, frame.frameId);
      if (frame.frameId === 0) prompts.arrived(frame.tabId, frame.document, frame.url);
      passkey.documentArrived(frame.tabId, frame.frameId, frame.document || null, frame.origin);
      return { menus: trusted, prompt: frame.frameId === 0 ? prompts.forTab(frame.tabId, frame.url, frame.document) : null };
    case "page:prompt":
      return frame.frameId === 0 ? prompts.forTab(frame.tabId, frame.url, frame.document) : null;
    case "page:menu": {
      if (!trusted) return null;
      const key = prompts.token();
      for (const [old, session] of menus) if (session.tabId === frame.tabId) menus.delete(old);
      menus.set(key, { tabId: frame.tabId, frameId: frame.frameId, url: frame.url, newPassword: request.newPassword });
      return key;
    }
    case "page:submitted": {
      if (!trusted || typeof request.username !== "string" || typeof request.password !== "string") return null;
      const key = await prompts.capture(
        frame.tabId,
        frame.url,
        request.username.slice(0, 4096),
        request.password.slice(0, 4096),
        request.pasted === true,
      );
      if (key)
        void chrome.tabs.sendMessage(frame.tabId, { kind: "prompt:show" } satisfies TabMessage, { frameId: 0 }).catch(() => undefined);
      return Boolean(key);
    }
    case "page:missed":
      if (trusted) prompts.miss(frame.tabId, frame.topUrl);
      return null;
    case "menu:moved": {
      const session = menus.get(request.token);
      if (session?.tabId === frame.tabId && session.frameId === frame.frameId) menuPorts.get(request.token)?.postMessage({ kind: "moved" });
      return null;
    }
    case "page:passkey": {
      if (request.operation !== "create" && request.operation !== "get") return null;
      const started =
        request.operation === "create"
          ? passkey.startRegistration(sender, request.request)
          : passkey.startAssertion(sender, request.request);
      return started.ok ? started.result : { ok: false, error: started.error };
    }
    case "page:passkey-cancel":
      passkey.cancelFrame(frame.tabId, frame.frameId, "aborted");
      return null;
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

async function resizeFrame(tabId: number, frameId: number, request: Extract<FrameRequest, { kind: "frame:height" }>): Promise<boolean> {
  const height = Number(request.height);
  if (!Number.isFinite(height)) return false;
  const message: TabMessage = { kind: "frame:height", token: request.token, height };
  await chrome.tabs.sendMessage(tabId, message, { frameId }).catch(() => undefined);
  return true;
}

async function openPopup(forPrompt: boolean): Promise<boolean> {
  popupForPrompt = forPrompt;
  await chrome.action.openPopup().catch(() => {
    popupForPrompt = false;
  });
  return true;
}

async function onFrame(request: FrameRequest, sender: chrome.runtime.MessageSender): Promise<unknown> {
  const tabId = sender.tab?.id;
  if (tabId === undefined) return null;
  if (isExtensionPage(sender, "inline-menu.html")) {
    const session = menus.get(request.token);
    if (!session || session.tabId !== tabId) return null;
    switch (request.kind) {
      case "generate":
        return session.newPassword ? vault.generate(request.options) : null;
      case "frame:open-popup":
        return openPopup(false);
      case "menu:init":
        return menuView(session);
      case "frame:height":
        return resizeFrame(tabId, session.frameId, request);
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
        const filled = sendFill(tabId, session.frameId, {
          kind: "fill",
          origin: new URL(session.url).origin,
          doc: null,
          username: entry.username,
          password: entry.hasPassword ? vault.reveal(vaultId, id, "password") : null,
          fromMenu: true,
        });
        return vault.recordUse(vaultId, id, filled);
      }
      case "menu:use":
        if (!session.newPassword || typeof request.password !== "string") return false;
        menus.delete(request.token);
        return sendFill(tabId, session.frameId, {
          kind: "fill",
          origin: new URL(session.url).origin,
          doc: null,
          username: null,
          password: request.password,
          fromMenu: true,
        });
    }
    return null;
  }
  const key =
    isExtensionPage(sender, "save-prompt.html") && "token" in request ? prompts.claim(request.token, tabId, frameOf(sender)) : null;
  if (key) {
    if (request.kind === "generate") return null;
    if (
      !["prompt:init", "prompt:dismiss", "prompt:active", "frame:open-popup", "prompt:settings"].includes(request.kind) &&
      !(await promptShown(tabId, key))
    )
      return COVERED;
    switch (request.kind) {
      case "frame:open-popup":
        return openPopup(true);
      case "prompt:settings":
        await chrome.runtime.openOptionsPage();
        return true;
      case "prompt:init":
        return prompts.view(key, tabId);
      case "prompt:save":
        return prompts.save(
          key,
          tabId,
          String(request.title).slice(0, 256),
          String(request.username).trim().slice(0, 256),
          String(request.vault),
        );
      case "prompt:update":
        return prompts.update(key, tabId, Number.isInteger(request.choice) ? request.choice : null);
      case "prompt:as-new":
        return prompts.asNew(key, tabId);
      case "prompt:undo":
        return prompts.undo(key, tabId);
      case "prompt:dismiss":
        return prompts.dismiss(key, tabId);
      case "prompt:active":
        return prompts.touch(key, tabId);
      case "prompt:never":
        return prompts.never(key, tabId);
      case "prompt:ask-again":
        return prompts.askAgain(key, tabId);
      case "prompt:open": {
        const target = prompts.savedItem(key, tabId);
        if (!target || !vault.isUnlocked()) return false;
        openTarget = target;
        await chrome.action.openPopup().catch(() => undefined);
        return true;
      }
    }
  } else if (request.kind === "prompt:init" && isExtensionPage(sender, "save-prompt.html")) {
    void chrome.tabs
      .sendMessage(tabId, { kind: "prompt:reoffer", token: request.token } satisfies TabMessage, { frameId: 0 })
      .catch(() => undefined);
  }
  return null;
}

async function secretKeyRow(bytes: Uint8Array | null): Promise<SettingsState["secretKey"]> {
  if (!bytes) return null;
  const shape = await vault.shape().catch(() => null);
  if (!shape?.needsSecretKey) return null;
  const stored = await readSecretKey();
  return { kept: stored !== null, since: stored?.kept ?? null };
}

async function settingsState(): Promise<SettingsState> {
  const unlocked = vault.isUnlocked();
  await vault.flush();
  const bytes = await readStore();
  const sites = await settings.neverSites();
  const added = await readPreference("vaultAdded");
  return {
    unlocked,
    hasVault: Boolean(bytes),
    settings: await settings.settings(),
    sites: unlocked ? sites : null,
    siteCount: sites.length,
    vault: bytes
      ? { added: typeof added === "number" ? added : null, bytes: bytes.byteLength, unreadable: !unlocked && (await vault.unreadable()) }
      : null,
    secretKey: await secretKeyRow(bytes),
    ...(await deletion.readAccountDeletion().then(({ error, ...rest }) => ({ ...rest, deletionError: error }))),
  };
}

async function onSettingsPage(request: SettingsRequest): Promise<unknown> {
  switch (request.kind) {
    case "settings:state":
      return settingsState();
    case "settings:flush":
      await vault.flushForCopy();
      return true;
    case "settings:remove-key":
      await vault.forgetSecretKey();
      await refreshIcon();
      return true;
    case "settings:remove":
      await vault.removeVault();
      await settings.clearNever();
      await writePreference("vaultAdded", null);
      deletion.clearDeletionAccountGone();
      await refreshIcon();
      return true;
    case "settings:deletion-status": {
      if (!vault.isUnlocked()) return { error: "locked" };
      const result = await deletion.readAccountDeletion();
      if (result.accountGone) return { error: "account-gone" };
      if (result.error) return { error: result.error };
      return result.deletion;
    }
    case "settings:deletion-schedule":
      if (!vault.isUnlocked()) return { error: "locked" };
      try {
        return await deletion.scheduleDeletion(String(request.password ?? ""));
      } catch (error) {
        const code = error && typeof error === "object" && "code" in error ? String((error as { code: string }).code) : "invalid";
        const message = error instanceof Error ? error.message : code;
        return { error: code, message };
      }
    case "settings:deletion-cancel":
      if (!vault.isUnlocked()) return { error: "locked" };
      try {
        return await deletion.cancelDeletion();
      } catch (error) {
        const code = error && typeof error === "object" && "code" in error ? String((error as { code: string }).code) : "invalid";
        const message = error instanceof Error ? error.message : code;
        return { error: code, message };
      }
  }
  if (!vault.isUnlocked()) return false;
  switch (request.kind) {
    case "settings:set":
      await settings.change(request.settings ?? {});
      return true;
    case "settings:ask-again":
      await settings.removeNever(String(request.site));
      return true;
  }
  return false;
}

function route(message: unknown, sender: chrome.runtime.MessageSender): Promise<unknown> | unknown {
  if (!message || typeof message !== "object" || typeof (message as { kind?: unknown }).kind !== "string") return null;
  const frame = pageFrame(sender);
  if (frame) return onPage(message as PageRequest, frame, sender);
  if (isExtensionPage(sender, "popup.html")) return onPopup(message as PopupRequest);
  if (isExtensionPage(sender, "settings.html")) return onSettingsPage(message as SettingsRequest);
  if (isExtensionPage(sender, "setup.html")) return (message as SetupRequest).kind === "setup:added" ? vaultAdded().then(() => true) : null;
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
      notice = null;
      popupForPrompt = false;
      if (!vault.isUnlocked()) prompts.dropLocked();
    });
    return;
  }
  if (port.name.startsWith("menu:") && isExtensionPage(sender, "inline-menu.html") && sender.tab?.id !== undefined) {
    const key = port.name.slice("menu:".length);
    if (menus.get(key)?.tabId === sender.tab.id) {
      menuPorts.set(key, port);
      port.onDisconnect.addListener(() => {
        if (menuPorts.get(key) === port) menuPorts.delete(key);
      });
      return;
    }
  }
  if (port.name.startsWith("prompt:") && isExtensionPage(sender, "save-prompt.html") && sender.tab?.id !== undefined) {
    const key = port.name.slice("prompt:".length);
    const claimed = prompts.claim(key, sender.tab.id, frameOf(sender));
    if (claimed) return prompts.attach(port, claimed);
  }
  port.disconnect();
});

chrome.tabs.onRemoved.addListener((tabId) => {
  prompts.dropTab(tabId);
  passkey.cancelTab(tabId, "tab-closed");
  subframes.delete(tabId);
  for (const [key, session] of menus) if (session.tabId === tabId) menus.delete(key);
});

chrome.tabs.onUpdated?.addListener((tabId, changeInfo) => {
  if (changeInfo.status === "loading" || changeInfo.url !== undefined) passkey.cancelTab(tabId, "navigation");
});

chrome.tabs.onReplaced?.addListener((_addedTabId, removedTabId) => {
  passkey.cancelTab(removedTabId, "document-replaced");
});

vault.onLockChange((unlocked) => {
  if (!unlocked) {
    prompts.dropAll();
    passkey.cancelOnLock();
    menus.clear();
    notice = null;
    openTarget = null;
  }
  void chrome.runtime.sendMessage({ kind: "state:changed" }).catch(() => undefined);
});

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  if (reason === "install" && !(await vault.hasVault())) await chrome.tabs.create({ url: "setup.html" });
});

void chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" }).catch(() => undefined);
startLifecycle();
