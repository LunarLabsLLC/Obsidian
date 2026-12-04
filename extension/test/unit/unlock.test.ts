import { expect, test } from "bun:test";
import { failedUnlock, SECRET_KEY_TEXT, unlockErrorText, WRONG_PASSWORD_TEXT } from "../../src/shared/unlock.ts";

test("a vault that needs a Secret Key is reported as such, not as a wrong password", () => {
  expect(failedUnlock(true)).toBe("needs-secret-key");
  expect(failedUnlock(false)).toBe("wrong-password");
});

test("each failed unlock result has its own message", () => {
  expect(unlockErrorText("needs-secret-key")).toBe(SECRET_KEY_TEXT);
  expect(unlockErrorText("wrong-password")).toBe(WRONG_PASSWORD_TEXT);
  expect(SECRET_KEY_TEXT).not.toBe(WRONG_PASSWORD_TEXT);
});
