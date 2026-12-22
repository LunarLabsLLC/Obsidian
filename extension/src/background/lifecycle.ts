import { readPreference, writePreference } from "../shared/store.ts";
import { onSettings, settings } from "./settings.ts";
import { forgetShape, hasVault, isUnlocked, lock, onLockChange } from "./vault.ts";

const KEEPALIVE_MS = 20_000;
const ICON_SIZES = [16, 19, 32, 38];
const CLEAR_PENDING = "clipboardClearPending";

let keepalive: ReturnType<typeof setInterval> | undefined;
let clipboardTimer: ReturnType<typeof setTimeout> | undefined;

async function clearClipboard(): Promise<void> {
  clearTimeout(clipboardTimer);
  clipboardTimer = undefined;
  if (typeof document !== "undefined") {
    await navigator.clipboard.writeText("");
    await writePreference(CLEAR_PENDING, false);
    return;
  }
  const url = chrome.runtime.getURL("offscreen.html");
  const contexts = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT] });
  if (!contexts.some((context) => context.documentUrl === url)) {
    await chrome.offscreen.createDocument({
      url,
      reasons: [chrome.offscreen.Reason.CLIPBOARD],
      justification: "Clear a copied password from the clipboard when the chosen time is up.",
    });
  }
  try {
    const cleared: unknown = await chrome.runtime.sendMessage({ kind: "offscreen:clear" });
    if (cleared === true) await writePreference(CLEAR_PENDING, false);
  } finally {
    await chrome.offscreen.closeDocument().catch(() => undefined);
  }
}

export async function scheduleClipboardClear(): Promise<number | null> {
  const seconds = (await settings()).clearSeconds;
  clearTimeout(clipboardTimer);
  clipboardTimer = seconds === null ? undefined : setTimeout(() => void clearClipboard().catch(() => undefined), seconds * 1000);
  await writePreference(CLEAR_PENDING, seconds !== null);
  return seconds;
}

let iconQueue: Promise<void> = Promise.resolve();

async function writeIcon(): Promise<void> {
  const unlocked = isUnlocked();
  const state = unlocked ? "unlocked" : (await hasVault()) ? "locked" : "no vault";
  const art = unlocked ? "unlocked" : "locked";
  await chrome.action.setIcon({ path: Object.fromEntries(ICON_SIZES.map((size) => [size, `icons/${art}-${size}.png`])) });
  await chrome.action.setTitle({ title: `Obsidian (${state})` });
}

export function refreshIcon(): Promise<void> {
  const run = iconQueue.then(writeIcon);
  iconQueue = run.catch(() => undefined);
  return run;
}

export function vaultAdded(): Promise<void> {
  forgetShape();
  return refreshIcon();
}

export function startLifecycle(): void {
  const idle = chrome.idle;
  void readPreference(CLEAR_PENDING).then((pending) => {
    if (pending === true) void clearClipboard().catch(() => undefined);
  });
  void settings().then(({ lockMinutes }) => idle.setDetectionInterval(lockMinutes * 60));
  onSettings(({ lockMinutes }) => idle.setDetectionInterval(lockMinutes * 60));
  idle.onStateChanged.addListener((state) => {
    if (state !== "active") lock();
  });
  onLockChange((unlocked) => {
    clearInterval(keepalive);
    keepalive = unlocked ? setInterval(() => void chrome.runtime.getPlatformInfo(), KEEPALIVE_MS) : undefined;
    if (!unlocked && clipboardTimer !== undefined) void clearClipboard().catch(() => undefined);
    void refreshIcon();
  });
  void readPreference("vaultAdded").catch(() => undefined);
  void refreshIcon();
}
