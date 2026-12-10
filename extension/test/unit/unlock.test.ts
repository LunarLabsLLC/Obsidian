import { expect, test } from "bun:test";
import { failedUnlock, NO_KEY_TEXT, NO_KEY_TITLE, REFUSED_WITH_KEY_TEXT, WRONG_PASSWORD_TEXT } from "../../src/shared/unlock.ts";

test("a refused unlock names the Secret Key only when this browser keeps one", () => {
  expect(failedUnlock(true)).toBe("refused-with-key");
  expect(failedUnlock(false)).toBe("wrong-password");
});

test("the refusal with a kept key blames neither secret alone", () => {
  expect(REFUSED_WITH_KEY_TEXT).toBe(
    "That did not unlock this vault. The master password or the Secret Key kept in this browser is wrong. Obsidian cannot tell which.",
  );
  expect(REFUSED_WITH_KEY_TEXT).not.toContain("password did not");
  expect(WRONG_PASSWORD_TEXT).toBe("That password did not unlock this vault.");
});

test("the screen for a vault without its key offers no password", () => {
  expect(NO_KEY_TITLE).toBe("This vault needs its Secret Key");
  expect(NO_KEY_TEXT).toContain("this browser does not have the key");
  expect(NO_KEY_TEXT).not.toContain("cannot unlock");
});
