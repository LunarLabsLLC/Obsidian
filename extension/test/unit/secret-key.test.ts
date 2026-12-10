import { expect, test } from "bun:test";
import {
  FAILED_CHECK_ERROR,
  formatSecretKey,
  KEY_UNCHANGED,
  keyErrorText,
  NOTHING_ADDED,
  secretKeySymbols,
  withPrefix,
} from "../../src/shared/secret-key.ts";

const GROUPS = "7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZA-1ES0";

test("lower case, spaces, a pasted kit line and no hyphens all come out as the same 8 groups", () => {
  expect(formatSecretKey(GROUPS)).toBe(GROUPS);
  expect(formatSecretKey(GROUPS.toLowerCase().replace(/-/g, " "))).toBe(GROUPS);
  expect(formatSecretKey(GROUPS.replace(/-/g, ""))).toBe(GROUPS);
  expect(formatSecretKey(`Secret Key: S1-${GROUPS}`)).toBe(GROUPS);
  expect(formatSecretKey(`S1 ${GROUPS}`)).toBe(GROUPS);
});

test("O is read as zero, I and L as one, and anything outside the alphabet is dropped", () => {
  expect(formatSecretKey("oilu")).toBe("011");
  expect(formatSecretKey("7k3m!9q wx?")).toBe("7K3M-9QWX");
});

test("the field never holds more than 32 characters", () => {
  expect(secretKeySymbols(formatSecretKey(`${GROUPS}ZZZZ`))).toBe(32);
  expect(secretKeySymbols(formatSecretKey(GROUPS.slice(0, 9)))).toBe(8);
});

test("the core parser is handed the key with its version prefix", () => {
  expect(withPrefix(GROUPS)).toBe(`S1-${GROUPS}`);
});

test("too few characters are counted, and a key that fails its check says what was not changed", () => {
  expect(keyErrorText("7K3M-9QWX-R2TD-HV5B-C8NP-4YJF-6GZ", NOTHING_ADDED)).toBe(
    "The Secret Key has 32 characters after S1. This one has 27.",
  );
  expect(keyErrorText(GROUPS, NOTHING_ADDED)).toBe(`${FAILED_CHECK_ERROR} Nothing was added.`);
  expect(keyErrorText(GROUPS, KEY_UNCHANGED)).toBe(`${FAILED_CHECK_ERROR} The key this browser keeps was not changed.`);
});
