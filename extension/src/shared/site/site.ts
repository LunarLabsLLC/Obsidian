import list from "./public_suffix_list.dat" with { type: "text" };

interface Rules {
  exact: Set<string>;
  wildcard: Set<string>;
  exception: Set<string>;
}

let rules: Rules | undefined;

function ascii(name: string): string {
  return new URL(`http://${name}`).hostname;
}

function load(): Rules {
  if (rules) return rules;
  const loaded: Rules = { exact: new Set(), wildcard: new Set(), exception: new Set() };
  for (const line of list.split("\n")) {
    const rule = line.trim().split(/\s/)[0];
    if (!rule || rule.startsWith("//")) continue;
    if (rule.startsWith("!")) loaded.exception.add(ascii(rule.slice(1)));
    else if (rule.startsWith("*.")) loaded.wildcard.add(ascii(rule.slice(2)));
    else loaded.exact.add(ascii(rule));
  }
  rules = loaded;
  return loaded;
}

export function isIpAddress(host: string): boolean {
  return /^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[");
}

function suffixLength(labels: string[]): number {
  const { exact, wildcard, exception } = load();
  let longest = 1;
  for (let i = labels.length - 1; i >= 0; i--) {
    const name = labels.slice(i).join(".");
    const count = labels.length - i;
    if (exception.has(name)) return count - 1;
    if (exact.has(name)) longest = Math.max(longest, count);
    const parent = labels.slice(i + 1).join(".");
    if (i < labels.length - 1 && wildcard.has(parent)) longest = Math.max(longest, count);
  }
  return longest;
}

export function registrableDomain(host: string): string | null {
  const name = host.toLowerCase().replace(/\.$/, "");
  if (!name || isIpAddress(name)) return null;
  const labels = name.split(".");
  if (labels.some((label) => !label)) return null;
  const suffix = suffixLength(labels);
  if (labels.length <= suffix) return null;
  return labels.slice(-suffix - 1).join(".");
}

export interface SiteUrl {
  scheme: "http:" | "https:";
  host: string;
  port: string;
}

export function parseSiteUrl(value: string): SiteUrl | null {
  const text = value.trim();
  if (!text) return null;
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(text) ? text : `https://${text}`);
  } catch {
    return null;
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return null;
  if (!url.hostname || url.username || url.password) return null;
  return { scheme: url.protocol, host: url.hostname.replace(/\.$/, ""), port: url.port };
}

export function siteKey(host: string): string {
  return registrableDomain(host) ?? host;
}

export function fillsOn(itemUrl: string, exactHost: boolean, pageUrl: string): boolean {
  const item = parseSiteUrl(itemUrl);
  const page = parseSiteUrl(pageUrl);
  if (!item || !page) return false;
  if (item.scheme === "https:" && page.scheme !== "https:") return false;
  const itemSite = registrableDomain(item.host);
  const pageSite = registrableDomain(page.host);
  if (exactHost || !itemSite || !pageSite) return item.host === page.host && item.port === page.port;
  return itemSite === pageSite;
}

export function siteFor(itemUrls: string[], exactHost: boolean, pageUrl: string | null): { url: string | null; fills: boolean } {
  const page = pageUrl ? parseSiteUrl(pageUrl) : null;
  const sites = itemUrls.flatMap((url) => {
    const site = parseSiteUrl(url);
    return site ? [{ url, scheme: site.scheme, host: site.host }] : [];
  });
  if (!pageUrl || !page) return { url: sites[0]?.url ?? itemUrls[0] ?? null, fills: false };
  const securePage = pageUrl.trim().replace(/^http:/i, "https:");
  const httpsOnly =
    page.scheme === "http:"
      ? sites.filter((site) => site.scheme === "https:" && (site.host === page.host || fillsOn(site.url, exactHost, securePage)))
      : [];
  const filling = httpsOnly.some((site) => site.host === page.host)
    ? []
    : sites.filter((site) => fillsOn(site.url, exactHost || httpsOnly.length > 0, pageUrl));
  const pageKey = siteKey(page.host);
  const near = sites.filter((site) => siteKey(site.host) === pageKey);
  const closest = [filling, httpsOnly, near, sites].find((group) => group.length) ?? [];
  const shown = closest.find((site) => site.host === page.host) ?? closest[0];
  return { url: shown?.url ?? itemUrls[0] ?? null, fills: filling.length > 0 };
}
