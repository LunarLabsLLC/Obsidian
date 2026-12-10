import { describe, expect, test } from "bun:test";
import { CHOICE_NOTICE_TAIL, DIFFERENT_FROM_EACH_LOGIN, PASSWORD_USED_ON, updateNotice } from "../../src/shared/notice.ts";

describe("notice after unlocking with a changed password", () => {
  test("several saved logins carry the host, not a login name", () => {
    expect(updateNotice("team.example", null, 2)).toEqual({ kind: "update-choice", host: "team.example" });
  });

  test("one saved login still names the login", () => {
    expect(updateNotice("mail.example", "Example Mail", 0)).toEqual({ kind: "update", title: "Example Mail" });
  });

  test("the sentence for several logins reads as the prompt says it", () => {
    const sentence = `${PASSWORD_USED_ON}team.example${DIFFERENT_FROM_EACH_LOGIN}${CHOICE_NOTICE_TAIL}`;
    expect(sentence).toBe(
      "The password you just used on team.example is different from each saved login. Nothing was changed. The page now asks which one to update.",
    );
  });
});
