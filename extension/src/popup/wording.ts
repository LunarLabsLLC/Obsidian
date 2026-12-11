import { fillsOn, isIpAddress, parseSiteUrl, registrableDomain } from "../shared/site/site.ts";

export type Part = string | { ident: string } | { name: string };

export interface Address {
  host: string;
  port: string | null;
}

export interface Tab extends Address {
  scheme: string | null;
}

export interface ItemAddress extends Address {
  exact: boolean;
  url: string | null;
}

export const siteOf = (host: string) => registrableDomain(host) ?? host;

export const portDecides = (item: { host: string; exact: boolean }) => item.exact || isIpAddress(item.host);

export const addressLabel = (address: Address) => (address.port ? `${address.host}:${address.port}` : address.host);

export const tabLabel = (tab: Address, itemPortDecides: boolean) =>
  itemPortDecides || isIpAddress(tab.host) ? addressLabel(tab) : tab.host;

export const headingLabel = (tab: Address) => tabLabel(tab, false);

export function reach(address: Address, exact: boolean): Part[] {
  if (portDecides({ host: address.host, exact })) return ["Fills on ", { ident: addressLabel(address) }, " only."];
  const site = siteOf(address.host);
  return address.host === site
    ? ["Fills on any address at ", { ident: address.host }, "."]
    : ["Fills on ", { ident: address.host }, " and any other address at ", { ident: site }, "."];
}

export function ipAddressLine(address: Address): Part[] {
  return [...reach(address, false), " A login for an IP address never fills on another address or port."];
}

export function schemeAlone(item: { url: string | null; exact: boolean }, tab: Tab): boolean {
  return Boolean(
    item.url &&
      tab.scheme === "http:" &&
      parseSiteUrl(item.url)?.scheme === "https:" &&
      fillsOn(item.url, item.exact, `https://${addressLabel(tab)}`),
  );
}

const SECURE: Part[] = ["a secure address (", { ident: "https" }, "). This tab is not secure (", { ident: "http" }, ")"];

export function offNote(item: ItemAddress, tab: Tab): Part[] {
  if (schemeAlone(item, tab)) return ["Saved for ", ...SECURE, ", so fill is off here; copying still works."];
  if (isIpAddress(item.host))
    return [
      "Saved for ",
      { ident: addressLabel(item) },
      ". This tab is ",
      { ident: addressLabel(tab) },
      ", so fill is off here; copying still works.",
    ];
  const decides = portDecides(item);
  return [
    "Set to fill on ",
    { ident: decides ? addressLabel(item) : item.host },
    " only. This tab is ",
    { ident: tabLabel(tab, decides) },
    ", so fill is off here; copying still works.",
  ];
}

export function copyNote(
  item: { url: string | null; host: string | null; port: string | null; exact: boolean; fills: boolean },
  tab: Tab,
): Part[] | null {
  if (!item.host || item.fills || !tab.host) return null;
  if (schemeAlone(item, tab)) return ["This login is for ", ...SECURE, ". Check where you paste it."];
  const decides = portDecides({ host: item.host, exact: item.exact });
  return [
    "This login is for ",
    { ident: decides ? addressLabel({ host: item.host, port: item.port }) : item.host },
    `, not this ${decides ? "address" : "site"}. Check where you paste it.`,
  ];
}

export function savedNotice(notice: { host: string; port: string | null; vault: string; address: boolean }): Part[] {
  if (!notice.address) return ["Saved ", { name: notice.host }, ` to ${notice.vault}. `];
  const label = isIpAddress(notice.host) ? addressLabel(notice) : notice.host;
  return ["Saved the login for ", { ident: label }, ` to ${notice.vault}. `];
}

export function unfilledNote(item: { username: string | null; hasPassword: boolean }): string {
  const held = [item.username && "the username", item.hasPassword && "the password"].filter(Boolean).join(" and ");
  return `Obsidian could not fill on this page. The sign-in form may be in a part of the page that Obsidian does not fill.${held ? ` Copy ${held} from the login instead.` : ""}`;
}

export const asText = (parts: Part[]) =>
  parts.map((part) => (typeof part === "string" ? part : "ident" in part ? part.ident : part.name)).join("");

export const WAITING_HEAD = "A login for ";
export const WAITING_MIDDLE = " is waiting. Nothing is saved until you confirm it on the page. It is held in memory for ";
export const WAITING_TAIL = " more and dropped if you close this popup.";
export const HELD_MARKS = [240, 180, 120, 60, 30, 10];

export const clock = (seconds: number) => `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;

export function spokenTime(seconds: number): string {
  const count = (n: number, unit: string) => `${n} ${unit}${n === 1 ? "" : "s"}`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  return [minutes > 0 && count(minutes, "minute"), (rest > 0 || minutes === 0) && count(rest, "second")].filter(Boolean).join(" ");
}

export const waitingSpoken = (host: string, seconds: number) =>
  `${WAITING_HEAD}${host}${WAITING_MIDDLE}${spokenTime(seconds)}${WAITING_TAIL}`;

export const droppedNote = (host: string): Part[] => [
  "The login for ",
  { ident: host },
  " was dropped. Nothing was saved. To save it, sign in on the page again.",
];

export function heldSpoken(host: string, seconds: number): string | null {
  if (seconds <= 0) return asText(droppedNote(host));
  return HELD_MARKS.includes(seconds) ? `The login for ${host} is held for ${spokenTime(seconds)} more.` : null;
}
