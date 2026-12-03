import type { Notice, PromptState, PromptView } from "../shared/messages.ts";
import { parseSiteUrl, siteKey } from "../shared/site/site.ts";
import { addNever, isNever, removeNever, settings } from "./settings.ts";
import * as vault from "./vault.ts";

const HOLD_MS = 5 * 60 * 1000;
const CAPTURE_WINDOW_MS = 60 * 1000;
const CAPTURES_PER_WINDOW = 5;

interface Pending {
  token: string;
  tabId: number;
  url: string;
  origin: string;
  host: string;
  site: string;
  username: string;
  password: string;
  createdAt: number;
  state: PromptState;
  before: PromptState;
  saved: { vault: string; id: string } | null;
  target: { vault: string; id: string; title: string; username: string | null } | null;
  undo: (() => Promise<void>) | null;
  timer: ReturnType<typeof setTimeout>;
}

const pending = new Map<string, Pending>();
const ports = new Map<string, Set<chrome.runtime.Port>>();
const captures = new Map<number, number[]>();

function withinLimit(tabId: number): boolean {
  const now = Date.now();
  const recent = (captures.get(tabId) ?? []).filter((at) => now - at < CAPTURE_WINDOW_MS);
  const allowed = recent.length < CAPTURES_PER_WINDOW;
  if (allowed) recent.push(now);
  captures.set(tabId, recent);
  return allowed;
}

export function token(): string {
  return [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

function refresh(entry: Pending): void {
  for (const port of ports.get(entry.token) ?? []) port.postMessage({ kind: "refresh" });
}

function forget(entry: Pending): void {
  entry.username = "";
  entry.password = "";
  clearTimeout(entry.timer);
}

function expire(entry: Pending): void {
  if (entry.state === "saved" || entry.state === "updated" || entry.state === "never") {
    drop(entry.token);
    return;
  }
  forget(entry);
  entry.state = "expired";
  refresh(entry);
}

export function drop(key: string): void {
  const entry = pending.get(key);
  if (!entry) return;
  forget(entry);
  pending.delete(key);
  for (const port of ports.get(key) ?? []) port.postMessage({ kind: "close" });
  void chrome.tabs.sendMessage(entry.tabId, { kind: "prompt:close" }, { frameId: 0 }).catch(() => undefined);
}

function classify(entry: Pending): void {
  if (!vault.isUnlocked()) {
    entry.state = "locked";
    return;
  }
  const same = vault.candidates(entry.url).filter((item) => item.fills && (item.username ?? "") === entry.username);
  const target = same[0];
  entry.target = target ? { vault: target.vault, id: target.id, title: target.title, username: target.username } : null;
  if (!target) {
    entry.state = "save";
    return;
  }
  entry.state = vault.reveal(target.vault, target.id, "password") === entry.password ? "saved" : "update";
}

export async function capture(tabId: number, url: string, username: string, password: string): Promise<string | null> {
  const site = parseSiteUrl(url);
  if (!site || !password) return null;
  if (!(await settings()).offer || (await isNever(siteKey(site.host)))) return null;
  if (!withinLimit(tabId)) return null;
  for (const [key, entry] of pending) if (entry.tabId === tabId) drop(key);
  const entry: Pending = {
    token: token(),
    tabId,
    url,
    origin: new URL(url).origin,
    host: site.host,
    site: siteKey(site.host),
    username,
    password,
    createdAt: Date.now(),
    state: "save",
    before: "save",
    saved: null,
    target: null,
    undo: null,
    timer: setTimeout(() => expire(entry), HOLD_MS),
  };
  classify(entry);
  if (entry.state === "saved") {
    forget(entry);
    return null;
  }
  pending.set(entry.token, entry);
  return entry.token;
}

export function forTab(tabId: number, url: string): string | null {
  const page = parseSiteUrl(url);
  for (const entry of pending.values()) {
    if (entry.tabId === tabId && page && siteKey(page.host) === siteKey(entry.host)) return entry.token;
  }
  return null;
}

export function lockedFor(tabId: number): { host: string; secondsLeft: number } | null {
  for (const entry of pending.values()) {
    if (entry.tabId === tabId && entry.state === "locked") {
      return { host: entry.host, secondsLeft: Math.max(0, Math.round((entry.createdAt + HOLD_MS - Date.now()) / 1000)) };
    }
  }
  return null;
}

export function view(key: string, tabId: number): PromptView | null {
  const entry = pending.get(key);
  if (!entry || entry.tabId !== tabId) return null;
  const unlocked = vault.isUnlocked();
  return {
    state: entry.state,
    host: entry.host,
    url: entry.origin,
    username: entry.state === "expired" ? "" : entry.username,
    password: entry.state === "save" || entry.state === "update" ? entry.password : "",
    site: entry.site,
    canOpen: typeof chrome.action.openPopup === "function",
    title: entry.host,
    vaults: unlocked ? vault.vaults() : [],
    savedTo: (unlocked && entry.state === "saved" && vault.vaults().find((info) => info.id === entry.saved?.vault)?.name) || "",
    item: entry.target ? { title: entry.target.title, username: entry.target.username } : null,
    secondsLeft: Math.max(0, Math.round((entry.createdAt + HOLD_MS - Date.now()) / 1000)),
  };
}

function owned(key: string, tabId: number): Pending | null {
  const entry = pending.get(key);
  return entry && entry.tabId === tabId ? entry : null;
}

async function store(entry: Pending, title: string, vaultId: string): Promise<void> {
  if (entry.state === "save") {
    const id = await vault.addLogin(vaultId, title || entry.host, entry.username, entry.password, entry.origin);
    entry.undo = () => vault.trash(vaultId, id);
    entry.saved = { vault: vaultId, id };
    entry.state = "saved";
  } else if (entry.state === "update" && entry.target) {
    const { vault: targetVault, id } = entry.target;
    const previous = vault.reveal(targetVault, id, "password");
    await vault.setPassword(targetVault, id, entry.password);
    entry.undo = () => vault.setPassword(targetVault, id, previous);
    entry.saved = { vault: targetVault, id };
    entry.state = "updated";
  }
  forget(entry);
  entry.timer = setTimeout(() => drop(entry.token), HOLD_MS);
  refresh(entry);
}

export async function save(key: string, tabId: number, title: string, vaultId: string): Promise<boolean> {
  const entry = owned(key, tabId);
  if (entry?.state !== "save" || !vault.isUnlocked()) return false;
  await store(entry, title, vaultId);
  return true;
}

export async function update(key: string, tabId: number): Promise<boolean> {
  const entry = owned(key, tabId);
  if (entry?.state !== "update" || !vault.isUnlocked()) return false;
  await store(entry, "", "");
  return true;
}

export async function undo(key: string, tabId: number): Promise<boolean> {
  const entry = owned(key, tabId);
  if (!entry?.undo || !vault.isUnlocked()) return false;
  await entry.undo();
  drop(key);
  return true;
}

export async function never(key: string, tabId: number): Promise<boolean> {
  const entry = owned(key, tabId);
  if ((entry?.state !== "save" && entry?.state !== "update") || !vault.isUnlocked()) return false;
  await addNever(entry.site);
  entry.before = entry.state;
  entry.state = "never";
  refresh(entry);
  return true;
}

export async function askAgain(key: string, tabId: number): Promise<boolean> {
  const entry = owned(key, tabId);
  if (entry?.state !== "never" || !vault.isUnlocked()) return false;
  await removeNever(entry.site);
  entry.state = entry.before;
  refresh(entry);
  return true;
}

export function savedItem(key: string, tabId: number): { vault: string; id: string } | null {
  return owned(key, tabId)?.saved ?? null;
}

export async function afterUnlock(tabId: number | undefined): Promise<{ notice: Notice; undo: (() => Promise<boolean>) | null } | null> {
  let result: { notice: Notice; undo: (() => Promise<boolean>) | null } | null = null;
  for (const entry of [...pending.values()]) {
    if (entry.state !== "locked") continue;
    classify(entry);
    const state = entry.state as PromptState;
    if (state === "saved") {
      drop(entry.token);
      continue;
    }
    if (entry.tabId !== tabId) {
      refresh(entry);
      continue;
    }
    if (state === "update") {
      refresh(entry);
      if (entry.target) result = { notice: { kind: "update", title: entry.target.title }, undo: null };
      continue;
    }
    const personal = vault.personalVault();
    await store(entry, entry.host, personal);
    result = {
      notice: { kind: "saved", host: entry.host, vault: vault.vaults().find((info) => info.id === personal)?.name ?? "" },
      undo: () => undo(entry.token, entry.tabId),
    };
  }
  return result;
}

export function dropTab(tabId: number): void {
  captures.delete(tabId);
  for (const [key, entry] of pending) if (entry.tabId === tabId) drop(key);
}

export function dropLocked(): void {
  for (const [key, entry] of pending) if (entry.state === "locked") drop(key);
}

export function dropAll(): void {
  for (const key of [...pending.keys()]) drop(key);
}

export function attach(port: chrome.runtime.Port, key: string): void {
  const set = ports.get(key) ?? new Set();
  set.add(port);
  ports.set(key, set);
  port.onDisconnect.addListener(() => {
    set.delete(port);
    if (!set.size) ports.delete(key);
  });
}
