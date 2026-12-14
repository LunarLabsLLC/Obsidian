import { isIpAddress, registrableDomain } from "../shared/site/site.ts";

export interface PasskeyOrigin {
  origin: string;
  rpId: string;
  registrableDomain: string | null;
}

const within = (name: string, parent: string) => name === parent || name.endsWith(`.${parent}`);

export function passkeyOrigin(sender: chrome.runtime.MessageSender, rpId?: string): PasskeyOrigin | null {
  if (!sender.origin || sender.origin === "null" || !sender.url) return null;
  let url: URL;
  try {
    url = new URL(sender.origin);
    if (url.origin !== sender.origin || new URL(sender.url).origin !== sender.origin) return null;
  } catch {
    return null;
  }
  const host = url.hostname;
  if (!host || isIpAddress(host)) return null;
  if (url.protocol !== "https:" && !(url.protocol === "http:" && within(host, "localhost"))) return null;
  const site = registrableDomain(host);
  const id = rpId ?? host;
  if (id !== host && !(site && within(host, id) && within(id, site))) return null;
  return { origin: sender.origin, rpId: id, registrableDomain: site };
}
