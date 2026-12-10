import { describe, expect, test } from "bun:test";
import { choiceMissing } from "../../src/frames/update-choice.ts";

describe("update choice", () => {
  test("several saved logins and none chosen is missing", () => {
    expect(choiceMissing(2, null)).toBe(true);
  });

  test("several saved logins and one chosen is not missing", () => {
    expect(choiceMissing(2, 0)).toBe(false);
    expect(choiceMissing(3, 2)).toBe(false);
  });

  test("a single saved login never needs a choice", () => {
    expect(choiceMissing(0, null)).toBe(false);
  });
});
