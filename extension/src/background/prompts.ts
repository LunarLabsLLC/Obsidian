import type { Notice, PromptState, PromptView } from "../shared/messages.ts";
import { updateNotice } from "../shared/notice.ts";
import { parseSiteUrl, siteKey } from "../shared/site/site.ts";
import { addNever, isNever, removeNever, settings } from "./settings.ts";
import * as vault from "./vault.ts";

const HOLD_MS = 5 * 60 * 1000;
const SAVED_MS = 8 * 1000;
const KEEPALIVE_MS = 20_000;
const CAPTURE_WINDOW_MS = 60 * 1000;
const CAPTURES_PER_WINDOW = 5;

interface Target {
  vault: string;
  id: string;
  title: string;
  username: string | null;
}

interface Pending {
  token: string;
  tabId: number;
  url: string;
  origin: string;
  host: string;
  site: string;
  username: string;
  password: string;
  pasted: boolean;
  createdAt: number;
  state: PromptState;
  before: PromptState;
  saved: { vault: string; id: string } | null;
  holder: string | null;
  nonce: string;
  frame: string | null;
  target: Target | null;
  choices: Target[];
  undo: (() => Promise<void>) | null;
  storing: boolean;
  closed: boolean;
  timer: ReturnType<typeof setTimeout>;
  closer: ReturnType<typeof setTimeout> | undefined;
}

const pending = new Map<string, Pending>();
const tops = new Map<number, string>();
const ports = new Map<string, Set<chrome.runtime.Port>>();
const captures = new Map<number, number[]>();
const missed = new Map<number, { site: string; at: number }>();
let keepalive: ReturnType<typeof setInterval> | undefined;

function keepWorkerWhileHolding(): void {
  const holding = [...pending.values()].some((entry) => entry.state !== "expired" && entry.state !== "known");
  if (holding && keepalive === undefined) keepalive = setInterval(() => void chrome.runtime.getPlatformInfo(), KEEPALIVE_MS);
  else if (!holding && keepalive !== undefined) {
    clearInterval(keepalive);
    keepalive = undefined;
  }
}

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
  clearTimeout(entry.closer);
}

function holdForRest(entry: Pending): void {
  entry.timer = setTimeout(() => drop(entry.token), Math.max(0, entry.createdAt + HOLD_MS - Date.now()));
}

function closeFrame(entry: Pending): void {
  entry.closed = true;
  void chrome.tabs.sendMessage(entry.tabId, { kind: "prompt:close" }, { frameId: 0 }).catch(() => undefined);
}

export function touch(key: string, tabId: number): boolean {
  const entry = owned(key, tabId);
  if (!entry || entry.closed || (entry.state !== "saved" && entry.state !== "updated")) return false;
  clearTimeout(entry.closer);
  entry.closer = setTimeout(() => closeFrame(entry), SAVED_MS);
  return true;
}

export function dismiss(key: string, tabId: number): boolean {
  const entry = owned(key, tabId);
  if (!entry) return false;
  if (entry.state === "saved" || entry.state === "updated") closeFrame(entry);
  else drop(key);
  return true;
}

export function noticeFor(tabId: number): { notice: Notice; key: string } | null {
  for (const entry of pending.values()) {
    if (entry.tabId !== tabId || !entry.undo) continue;
    if (entry.state === "updated") return { notice: { kind: "updated", title: entry.target?.title ?? entry.host }, key: entry.token };
    if (entry.state === "saved")
      return {
        notice: {
          kind: "saved",
          host: entry.host,
          port: parseSiteUrl(entry.url)?.port || null,
          address: true,
          vault: vault.vaults().find((info) => info.id === entry.saved?.vault)?.name ?? "",
        },
        key: entry.token,
      };
  }
  return null;
}

export function drop(key: string): void {
  const entry = pending.get(key);
  if (!entry) return;
  forget(entry);
  pending.delete(key);
  keepWorkerWhileHolding();
  for (const port of ports.get(key) ?? []) port.postMessage({ kind: "close" });
  void chrome.tabs.sendMessage(entry.tabId, { kind: "prompt:close" }, { frameId: 0 }).catch(() => undefined);
}

function classify(entry: Pending): void {
  if (!vault.isUnlocked()) {
    entry.state = "locked";
    return;
  }
  const logins: Target[] = vault
    .candidates(entry.url)
    .filter((item) => item.fills && item.hasPassword)
    .map((item) => ({ vault: item.vault, id: item.id, title: item.title, username: item.username }));
  const same = logins.find((login) => vault.reveal(login.vault, login.id, "password") === entry.password);
  entry.target = same ?? (logins.length === 1 ? logins[0] : null);
  entry.choices = same || logins.length < 2 ? [] : logins;
  entry.state = same ? "known" : logins.length ? "update" : "save";
}

export function miss(tabId: number, url: string): void {
  const site = parseSiteUrl(url);
  if (!site || [...pending.values()].some((entry) => entry.tabId === tabId)) return;
  missed.set(tabId, { site: siteKey(site.host), at: Date.now() });
}

export function missedOn(tabId: number, url: string): boolean {
  const flag = missed.get(tabId);
  const site = parseSiteUrl(url);
  const holds = Boolean(flag && site && flag.site === siteKey(site.host) && Date.now() - flag.at < HOLD_MS);
  if (!holds) missed.delete(tabId);
  return holds;
}

export async function capture(tabId: number, url: string, username: string, password: string, pasted: boolean): Promise<string | null> {
  const site = parseSiteUrl(url);
  if (!site || !password) return null;
  missed.delete(tabId);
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
    pasted,
    createdAt: Date.now(),
    state: "save",
    before: "save",
    saved: null,
    holder: null,
    nonce: "",
    frame: null,
    target: null,
    choices: [],
    undo: null,
    storing: false,
    closed: false,
    timer: setTimeout(() => drop(entry.token), HOLD_MS),
    closer: undefined,
  };
  classify(entry);
  if (entry.state === "known") {
    forget(entry);
    if (!pasted) return null;
    holdForRest(entry);
  }
  pending.set(entry.token, entry);
  keepWorkerWhileHolding();
  return entry.token;
}

export function arrived(tabId: number, document: string, url: string): void {
  tops.set(tabId, document);
  missedOn(tabId, url);
}

export function forTab(tabId: number, url: string, document: string): string | null {
  const page = parseSiteUrl(url);
  if (!tops.has(tabId)) tops.set(tabId, document);
  if (tops.get(tabId) !== document) return null;
  for (const entry of pending.values()) {
    if (entry.closed) continue;
    if (entry.tabId === tabId && page && siteKey(page.host) === siteKey(entry.host)) return handOut(entry, document);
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
    choices: entry.state === "update" ? entry.choices.map(({ title, username }) => ({ title, username })) : [],
    secondsLeft: Math.max(0, Math.round((entry.createdAt + HOLD_MS - Date.now()) / 1000)),
  };
}

function owned(key: string, tabId: number): Pending | null {
  const entry = pending.get(key);
  return entry && entry.tabId === tabId ? entry : null;
}

function handOut(entry: Pending, document: string): string {
  if (entry.holder !== document) {
    entry.holder = document;
    entry.nonce = token();
    entry.frame = null;
  }
  return `${entry.token}.${entry.nonce}`;
}

export function claim(credential: string, tabId: number, frame: string): string | null {
  const [key = "", nonce] = String(credential).split(".");
  const entry = owned(key, tabId);
  if (!entry || !nonce || nonce !== entry.nonce) return null;
  entry.frame ??= frame;
  return entry.frame === frame ? key : null;
}

async function store(entry: Pending, title: string, vaultId: string): Promise<void> {
  entry.storing = true;
  try {
    await write(entry, title, vaultId);
  } finally {
    entry.storing = false;
  }
  forget(entry);
  entry.timer = setTimeout(() => drop(entry.token), HOLD_MS);
  entry.closer = setTimeout(() => closeFrame(entry), SAVED_MS);
  refresh(entry);
}

async function write(entry: Pending, title: string, vaultId: string): Promise<void> {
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
}

export async function save(key: string, tabId: number, title: string, username: string, vaultId: string): Promise<boolean> {
  const entry = owned(key, tabId);
  if (entry?.state !== "save" || entry.storing || !vault.isUnlocked()) return false;
  entry.username = username;
  await store(entry, title, vaultId);
  return true;
}

export async function update(key: string, tabId: number, choice: number | null): Promise<boolean> {
  const entry = owned(key, tabId);
  if (entry?.state !== "update" || entry.storing || !vault.isUnlocked()) return false;
  if (entry.choices.length) entry.target = (choice !== null && entry.choices[choice]) || null;
  if (!entry.target) return false;
  await store(entry, "", "");
  return true;
}

export function asNew(key: string, tabId: number): boolean {
  const entry = owned(key, tabId);
  if (entry?.state !== "update" || entry.storing || !vault.isUnlocked()) return false;
  entry.state = "save";
  entry.target = null;
  entry.choices = [];
  refresh(entry);
  return true;
}

export async function undo(key: string, tabId: number): Promise<boolean> {
  const entry = owned(key, tabId);
  if (!entry?.undo || entry.storing || !vault.isUnlocked()) return false;
  await entry.undo();
  drop(key);
  return true;
}

export async function never(key: string, tabId: number): Promise<boolean> {
  const entry = owned(key, tabId);
  if ((entry?.state !== "save" && entry?.state !== "update") || entry.storing || !vault.isUnlocked()) return false;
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

export function afterUnlock(tabId: number | undefined): Notice | null {
  let result: Notice | null = null;
  for (const entry of [...pending.values()]) {
    if (entry.state !== "locked") continue;
    classify(entry);
    const state = entry.state as PromptState;
    const active = entry.tabId === tabId;
    if (state === "known") {
      if (active && entry.target) result = { kind: "already-saved", title: entry.target.title };
      forget(entry);
      holdForRest(entry);
    }
    refresh(entry);
    if (!active) continue;
    if (state === "update") result = updateNotice(entry.host, entry.target?.title ?? null, entry.choices.length);
    else if (state === "save") result = { kind: "save-waiting", host: entry.host };
  }
  keepWorkerWhileHolding();
  return result;
}

export function dropTab(tabId: number): void {
  captures.delete(tabId);
  missed.delete(tabId);
  tops.delete(tabId);
  for (const [key, entry] of pending) if (entry.tabId === tabId) drop(key);
}

export function dropLocked(): void {
  for (const [key, entry] of pending) if (entry.state === "locked") drop(key);
}

export function dropAll(): void {
  missed.clear();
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
