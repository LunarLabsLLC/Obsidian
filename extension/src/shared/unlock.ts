export type UnlockResult = "unlocked" | "cancelled" | "wrong-password" | "needs-secret-key" | "refused-with-key" | "unreadable";

export const WRONG_PASSWORD_TEXT = "That password did not unlock this vault.";
export const REFUSED_WITH_KEY_TEXT =
  "That did not unlock this vault. The master password or the Secret Key kept in this browser is wrong. Obsidian cannot tell which.";

export const NO_KEY_TITLE = "This vault needs its Secret Key";
export const NO_KEY_TEXT = "It is protected by your master password and a Secret Key, and this browser does not have the key.";
export const NO_KEY_ONCE = "You enter it once, on a page that opens in a tab. After that, unlocking asks for your master password only.";
export const ENTER_KEY = "Enter the Secret Key";
export const ENTER_KEY_AGAIN = "Enter the Secret Key again";

export const UNREADABLE_TITLE = "This vault cannot be read";
export const UNREADABLE_CAUSE = "The copy in this browser is damaged.";
export const UNREADABLE_STEP = "Remove the vault in Settings, then add your vault file again.";
export const UNREADABLE_LOSS = "Logins saved only in this browser may be lost. The file you added the vault from is not changed.";

export function isUnreadable(error: unknown): boolean {
  return (error as Error | undefined)?.message === "unreadable";
}

export function failedUnlock(hasSecretKey: boolean, error?: unknown): UnlockResult {
  if (isUnreadable(error)) return "unreadable";
  return hasSecretKey ? "refused-with-key" : "wrong-password";
}

export const KEY_PAGE = "setup.html?step=key";
export const KEY_REPLACE_PAGE = "setup.html?step=replace";
