import type { Settings } from "../shared/messages.ts";
import { readPreference, writePreference } from "../shared/store.ts";

export const LOCK_MINUTES = [1, 5, 15, 60, 240];
export const CLEAR_SECONDS = [30, 60, 120, null];
export const DEFAULTS: Settings = { lockMinutes: 15, clearSeconds: 30, offer: true };

let cached: Settings | undefined;
let writing = Promise.resolve<unknown>(undefined);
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
  if (!cached) cached = valid(((await readPreference("settings")) as Partial<Settings>) ?? {});
  return cached;
}

function writeInOrder<T>(update: () => Promise<T>): Promise<T> {
  const next = writing.catch(() => undefined).then(update);
  writing = next;
  return next;
}

export function change(update: Partial<Settings>): Promise<Settings> {
  return writeInOrder(async () => {
    const next = valid({ ...(await settings()), ...update });
    await writePreference("settings", next);
    cached = next;
    for (const listener of listeners) listener(next);
    return next;
  });
}

export function onSettings(listener: (settings: Settings) => void): void {
  listeners.add(listener);
}

export async function neverSites(): Promise<string[]> {
  const sites = await readPreference("neverSites");
  return Array.isArray(sites) ? sites.filter((site): site is string => typeof site === "string") : [];
}

export async function isNever(site: string): Promise<boolean> {
  return (await neverSites()).includes(site);
}

export function addNever(site: string): Promise<void> {
  return writeInOrder(async () => {
    const sites = await neverSites();
    if (!sites.includes(site)) await writePreference("neverSites", [...sites, site].sort());
  });
}

export function removeNever(site: string): Promise<void> {
  return writeInOrder(async () => {
    const sites = await neverSites();
    await writePreference(
      "neverSites",
      sites.filter((entry) => entry !== site),
    );
  });
}

export function clearNever(): Promise<void> {
  return writeInOrder(() => writePreference("neverSites", []));
}
