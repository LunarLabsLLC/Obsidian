import { expect, test } from "bun:test";
import { failedUnlock, SECRET_KEY_LEAD, SECRET_KEY_TEXT, WRONG_PASSWORD_TEXT } from "../../src/shared/unlock.ts";

test("a vault that needs a Secret Key is reported as such, not as a wrong password", () => {
  expect(failedUnlock(true)).toBe("needs-secret-key");
  expect(failedUnlock(false)).toBe("wrong-password");
});

test("the Secret Key notice does not read as a wrong password", () => {
  expect(SECRET_KEY_LEAD).toBe("This vault also needs its Secret Key.");
  expect(SECRET_KEY_TEXT).toBe(
    "This version of the extension cannot unlock it with any password. It still opens with the command-line tool.",
  );
  expect(SECRET_KEY_TEXT).not.toContain("password did not");
  expect(SECRET_KEY_LEAD).not.toBe(WRONG_PASSWORD_TEXT);
});
