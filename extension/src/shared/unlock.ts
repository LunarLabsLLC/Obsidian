export type UnlockResult = "unlocked" | "wrong-password" | "needs-secret-key";

export const WRONG_PASSWORD_TEXT = "That password did not unlock this vault.";
export const SECRET_KEY_TEXT = "This vault is protected by a Secret Key, which the extension cannot use yet.";

export function failedUnlock(requiresSecretKey: boolean): UnlockResult {
  return requiresSecretKey ? "needs-secret-key" : "wrong-password";
}

export function unlockErrorText(result: UnlockResult): string {
  return result === "needs-secret-key" ? SECRET_KEY_TEXT : WRONG_PASSWORD_TEXT;
}
