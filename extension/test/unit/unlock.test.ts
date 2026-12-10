import { expect, test } from "bun:test";
import {
  failedUnlock,
  NO_KEY_TEXT,
  NO_KEY_TITLE,
  REFUSED_WITH_KEY_TEXT,
  UNREADABLE_CAUSE,
  UNREADABLE_LOSS,
  UNREADABLE_STEP,
  UNREADABLE_TITLE,
  WRONG_PASSWORD_TEXT,
} from "../../src/shared/unlock.ts";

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

test("a copy that cannot be read is not reported as a refused unlock", () => {
  expect(failedUnlock(true, new Error("unreadable"))).toBe("unreadable");
  expect(failedUnlock(false, new Error("unreadable"))).toBe("unreadable");
  expect(failedUnlock(true, new Error("refused"))).toBe("refused-with-key");
  expect(failedUnlock(false, new Error("refused"))).toBe("wrong-password");
  expect(failedUnlock(false, new Error("unsupported"))).toBe("wrong-password");
});

test("the screen for a damaged copy blames no secret and says what is lost", () => {
  const said = [UNREADABLE_TITLE, UNREADABLE_CAUSE, UNREADABLE_STEP, UNREADABLE_LOSS].join(" ");
  expect(UNREADABLE_TITLE).toBe("This vault cannot be read");
  expect(said).not.toContain("wrong");
  expect(said).not.toContain("did not unlock");
  expect(UNREADABLE_STEP).toBe("Remove the vault in Settings, then add your vault file again.");
  expect(UNREADABLE_LOSS).toContain("may be lost");
  expect(UNREADABLE_LOSS).toContain("The file you added the vault from is not changed.");
});
