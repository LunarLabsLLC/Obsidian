import { lock, onLockChange } from "./vault.ts";

const IDLE_LOCK_SECONDS = 15 * 60;
const KEEPALIVE_MS = 20_000;
const CLIPBOARD_CLEAR_MS = 30_000;

let keepalive: ReturnType<typeof setInterval> | undefined;
let clipboardTimer: ReturnType<typeof setTimeout> | undefined;

async function clearClipboard(): Promise<void> {
  clearTimeout(clipboardTimer);
  clipboardTimer = undefined;
  if (typeof document !== "undefined") {
    await navigator.clipboard.writeText("").catch(() => undefined);
    return;
  }
  const url = chrome.runtime.getURL("offscreen.html");
  const contexts = await chrome.runtime.getContexts({ contextTypes: [chrome.runtime.ContextType.OFFSCREEN_DOCUMENT] });
  if (!contexts.some((context) => context.documentUrl === url)) {
    await chrome.offscreen.createDocument({
      url,
      reasons: [chrome.offscreen.Reason.CLIPBOARD],
      justification: "Clear a copied password from the clipboard after 30 seconds.",
    });
  }
  await chrome.runtime.sendMessage({ kind: "offscreen:clear" }).catch(() => undefined);
  await chrome.offscreen.closeDocument().catch(() => undefined);
}

export function scheduleClipboardClear(): void {
  clearTimeout(clipboardTimer);
  clipboardTimer = setTimeout(() => void clearClipboard(), CLIPBOARD_CLEAR_MS);
}

export function startLifecycle(): void {
  chrome.idle.setDetectionInterval(IDLE_LOCK_SECONDS);
  chrome.idle.onStateChanged.addListener((state) => {
    if (state !== "active") lock();
  });
  onLockChange((unlocked) => {
    clearInterval(keepalive);
    keepalive = unlocked ? setInterval(() => void chrome.runtime.getPlatformInfo(), KEEPALIVE_MS) : undefined;
    if (!unlocked && clipboardTimer !== undefined) void clearClipboard();
  });
}
