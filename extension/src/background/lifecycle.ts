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
    await navigator.clipboard.writeText("").catch(() => undefined);
    await chrome.storage.local.remove(CLEAR_PENDING);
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
  await chrome.runtime.sendMessage({ kind: "offscreen:clear" }).catch(() => undefined);
  await chrome.offscreen.closeDocument().catch(() => undefined);
  await chrome.storage.local.remove(CLEAR_PENDING);
}

export async function scheduleClipboardClear(): Promise<number | null> {
  const seconds = (await settings()).clearSeconds;
  clearTimeout(clipboardTimer);
  clipboardTimer = seconds === null ? undefined : setTimeout(() => void clearClipboard(), seconds * 1000);
  if (seconds === null) await chrome.storage.local.remove(CLEAR_PENDING);
  else await chrome.storage.local.set({ [CLEAR_PENDING]: true });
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

export function startLifecycle(): void {
  void chrome.storage.local.get(CLEAR_PENDING).then((stored) => {
    if (stored[CLEAR_PENDING] === true) void clearClipboard();
  });
  void settings().then(({ lockMinutes }) => chrome.idle.setDetectionInterval(lockMinutes * 60));
  onSettings(({ lockMinutes }) => chrome.idle.setDetectionInterval(lockMinutes * 60));
  chrome.idle.onStateChanged.addListener((state) => {
    if (state !== "active") lock();
  });
  onLockChange((unlocked) => {
    clearInterval(keepalive);
    keepalive = unlocked ? setInterval(() => void chrome.runtime.getPlatformInfo(), KEEPALIVE_MS) : undefined;
    if (!unlocked && clipboardTimer !== undefined) void clearClipboard();
    void refreshIcon();
  });
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local" || !("vaultAdded" in changes)) return;
    forgetShape();
    void refreshIcon();
  });
  void refreshIcon();
}
