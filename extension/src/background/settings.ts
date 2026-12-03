import type { Settings } from "../shared/messages.ts";

export const LOCK_MINUTES = [1, 5, 15, 60, 240];
export const CLEAR_SECONDS = [30, 60, 120, null];
export const DEFAULTS: Settings = { lockMinutes: 15, clearSeconds: 30, offer: true };

let cached: Settings | undefined;
const listeners = new Set<(settings: Settings) => void>();

function valid(settings: Partial<Settings>): Settings {
  const merged = { ...DEFAULTS, ...settings };
  return {
    lockMinutes: LOCK_MINUTES.includes(merged.lockMinutes) ? merged.lockMinutes : DEFAULTS.lockMinutes,
    clearSeconds: CLEAR_SECONDS.includes(merged.clearSeconds) ? merged.clearSeconds : DEFAULTS.clearSeconds,
    offer: typeof merged.offer === "boolean" ? merged.offer : DEFAULTS.offer,
  };
}

export async function settings(): Promise<Settings> {
  if (!cached) cached = valid(((await chrome.storage.local.get("settings")).settings as Partial<Settings>) ?? {});
  return cached;
}

export async function change(update: Partial<Settings>): Promise<Settings> {
  const next = valid({ ...(await settings()), ...update });
  await chrome.storage.local.set({ settings: next });
  cached = next;
  for (const listener of listeners) listener(next);
  return next;
}

export function onSettings(listener: (settings: Settings) => void): void {
  listeners.add(listener);
}

export async function neverSites(): Promise<string[]> {
  const sites = (await chrome.storage.local.get("neverSites")).neverSites;
  return Array.isArray(sites) ? sites.filter((site): site is string => typeof site === "string") : [];
}

export async function isNever(site: string): Promise<boolean> {
  return (await neverSites()).includes(site);
}

export async function addNever(site: string): Promise<void> {
  const sites = await neverSites();
  if (!sites.includes(site)) await chrome.storage.local.set({ neverSites: [...sites, site].sort() });
}

export async function removeNever(site: string): Promise<void> {
  await chrome.storage.local.set({ neverSites: (await neverSites()).filter((entry) => entry !== site) });
}

export async function clearNever(): Promise<void> {
  await chrome.storage.local.remove("neverSites");
}
