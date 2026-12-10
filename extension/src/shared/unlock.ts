export type UnlockResult = "unlocked" | "wrong-password" | "needs-secret-key";

export const WRONG_PASSWORD_TEXT = "That password did not unlock this vault.";
export const SECRET_KEY_LEAD = "This vault also needs its Secret Key.";
export const SECRET_KEY_TEXT =
  "This version of the extension cannot unlock it with any password. It still opens with the command-line tool.";

export function failedUnlock(requiresSecretKey: boolean): UnlockResult {
  return requiresSecretKey ? "needs-secret-key" : "wrong-password";
}
