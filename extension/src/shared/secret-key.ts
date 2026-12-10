export const SECRET_KEY_PREFIX = "S1";
export const SECRET_KEY_SYMBOLS = 32;
const OUTSIDE_ALPHABET = /[^0-9A-HJKMNP-TV-Z]/g;
const KIT_LINE = /(?:^|\s)S1[-\s]/;
const GROUPS = /(.{4})(?=.)/g;

export type SecretKeyCheck = "ok" | "malformed" | "unsupported-version" | "failed-check";

export function formatSecretKey(typed: string): string {
  const upper = typed.toUpperCase();
  const line = KIT_LINE.exec(upper);
  const body = line ? upper.slice(line.index + line[0].length) : upper;
  let symbols = body.replace(/O/g, "0").replace(/[IL]/g, "1").replace(OUTSIDE_ALPHABET, "");
  if (symbols.length > SECRET_KEY_SYMBOLS && symbols.startsWith(SECRET_KEY_PREFIX)) symbols = symbols.slice(SECRET_KEY_PREFIX.length);
  return symbols.slice(0, SECRET_KEY_SYMBOLS).replace(GROUPS, "$1-");
}

export function secretKeySymbols(formatted: string): number {
  return formatted.replace(/-/g, "").length;
}

export function withPrefix(formatted: string): string {
  return `${SECRET_KEY_PREFIX}-${formatted}`;
}

export const shortKeyError = (symbols: number) => `The Secret Key has 32 characters after S1. This one has ${symbols}.`;

export const FAILED_CHECK_ERROR =
  "This key does not pass its check for this vault. A character is mistyped, or the key belongs to a different vault. Compare each group with your kit.";

export const NOTHING_ADDED = " Nothing was added.";
export const KEY_UNCHANGED = " The key this browser keeps was not changed.";

export function keyErrorText(formatted: string, tail: string): string {
  const symbols = secretKeySymbols(formatted);
  if (symbols < SECRET_KEY_SYMBOLS) return shortKeyError(symbols);
  return `${FAILED_CHECK_ERROR}${tail}`;
}
