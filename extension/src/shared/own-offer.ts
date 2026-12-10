import { confirmButton } from "./ui/ui.ts";

export interface OwnOffer {
  title: string;
  step: string;
  state: string;
  before: string;
  shown: string;
  after: string;
  address: string;
  opens: boolean;
  action: string;
}

export function ownOffer(firefox: boolean): OwnOffer {
  return firefox
    ? {
        title: "Firefox's own offer to save passwords",
        step: "Turn off Firefox's own offer to save passwords, or it asks about every sign-in too, next to Obsidian's prompt.",
        state:
          "Obsidian cannot see or change this setting. While it is on, Firefox asks about every sign-in too, next to Obsidian's prompt.",
        before: "Open ",
        shown: "about:preferences#passwordsAutofill",
        after: ' in a new tab and clear "Ask to save passwords".',
        address: "about:preferences#passwordsAutofill",
        opens: false,
        action: "Copy the address",
      }
    : {
        title: "The browser's own offer to save passwords",
        step: "Turn off the browser's own offer to save passwords, or it asks about every sign-in too and covers most of Obsidian's prompt.",
        state:
          "Obsidian cannot see or change this setting. While it is on, the browser asks about every sign-in too and covers most of Obsidian's prompt.",
        before: "In Chrome and Chromium, ",
        shown: "open the password settings",
        after: ' and turn off "Offer to save passwords and passkeys".',
        address: "chrome://password-manager/settings",
        opens: true,
        action: "Open password settings",
      };
}

export const thisBrowsersOffer = () => ownOffer(chrome.runtime.getURL("").startsWith("moz-extension:"));

export async function followOwnOffer(offer: OwnOffer, button: HTMLButtonElement): Promise<void> {
  if (offer.opens) {
    await chrome.tabs.create({ url: offer.address });
    return;
  }
  await navigator.clipboard.writeText(offer.address);
  confirmButton(button, "Address copied");
}
