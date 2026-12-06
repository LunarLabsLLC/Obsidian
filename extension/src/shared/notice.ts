import type { Notice } from "./messages.ts";

export const PASSWORD_USED_ON = "The password you just used on ";
export const DIFFERENT_FROM_EACH_LOGIN = " is different from each saved login.";
export const CHOICE_NOTICE_TAIL = " Nothing was changed. The page now asks which one to update.";

export function updateNotice(host: string, targetTitle: string | null, choiceCount: number): Notice {
  if (choiceCount > 0) return { kind: "update-choice", host };
  return { kind: "update", title: targetTitle ?? host };
}
