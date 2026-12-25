import { serverHost } from "../shared/deletion.ts";
import type { Settings, SettingsRequest, SettingsState } from "../shared/messages.ts";
import { followOwnOffer, thisBrowsersOffer } from "../shared/own-offer.ts";
import { readStore } from "../shared/store.ts";
import { announce, dialog, flash, h, icon } from "../shared/ui/ui.ts";
import { ENTER_KEY, KEY_PAGE } from "../shared/unlock.ts";
import { deletionBanner, openDeleteAccountDialog } from "./delete-account.ts";
import { latestOnly } from "./latest.ts";

const root = document.getElementById("page") as HTMLElement;
const LOCK: [string, string][] = [
  ["1", "1 minute"],
  ["5", "5 minutes"],
  ["15", "15 minutes"],
  ["60", "1 hour"],
  ["240", "4 hours"],
];
const VAULT_GROUP = "Vault in this browser";
const CLEAR: [string, string][] = [
  ["30", "30 seconds"],
  ["60", "1 minute"],
  ["120", "2 minutes"],
  ["never", "Never"],
];

function ask<T>(request: SettingsRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

const slug = (text: string) => text.replace(/\W+/g, "-").toLowerCase();

const setting = (title: string, desc: string, control: HTMLElement | (HTMLElement | false)[], id?: string) =>
  h(
    "div",
    { class: "setting" },
    h(
      "div",
      { class: "setting__body" },
      h(id ? "label" : "span", { class: "setting__title", for: id, text: title }),
      h("span", { class: "setting__desc", id: id && `${id}-desc`, text: desc }),
    ),
    control,
  );

const group = (title: string, ...rows: HTMLElement[]) =>
  h("section", { "aria-labelledby": `g-${slug(title)}` }, h("h2", { class: "section-head", id: `g-${slug(title)}`, text: title }), rows);

function select(id: string, options: [string, string][], value: string, locked: boolean, onPick: (value: string, text: string) => void) {
  const control = h(
    "select",
    {
      id,
      disabled: locked,
      "aria-describedby": `${id}-desc`,
      onchange: (event: Event) => {
        const target = event.target as HTMLSelectElement;
        onPick(target.value, target.selectedOptions[0].text);
      },
    },
    options.map(([option, text]) => h("option", { value: option, selected: option === value, text })),
  );
  return h("span", { class: "select" }, control, icon("chevron.down"));
}

async function change(update: Partial<Settings>, said: string): Promise<void> {
  if (await ask<boolean>({ kind: "settings:set", settings: update })) announce(said);
  else await render();
}

function day(time: number): string {
  return new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", year: "numeric" }).format(time);
}

function size(bytes: number): string {
  return bytes >= 1048576 ? `${Math.round(bytes / 1048576)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;
}

async function download(button: HTMLButtonElement): Promise<void> {
  if (button.getAttribute("aria-busy") === "true") return;
  button.setAttribute("aria-busy", "true");
  button.replaceChildren(h("span", { class: "spinner" }), "Saving a copy");
  let bytes: Awaited<ReturnType<typeof readStore>> = null;
  try {
    const flushed = await ask<boolean>({ kind: "settings:flush" });
    if (flushed === true) bytes = await readStore();
  } catch {
    bytes = null;
  } finally {
    button.removeAttribute("aria-busy");
    button.replaceChildren(icon("action.download"), "Save a copy");
  }
  if (!bytes) {
    flash(button.closest(".setting")?.querySelector(".setting__desc") ?? null, "Couldn’t save a copy. Try again.");
    return;
  }
  const now = new Date();
  const date = [now.getFullYear(), now.getMonth() + 1, now.getDate()].map((part) => String(part).padStart(2, "0")).join("-");
  const name = `obsidian-vault-${date}.sqlite`;
  const url = URL.createObjectURL(new Blob([new Uint8Array(bytes)], { type: "application/vnd.sqlite3" }));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  announce(`Download started: ${name}`);
}

function saveCopy(): HTMLButtonElement {
  const button: HTMLButtonElement = h(
    "button",
    { type: "button", class: "btn", id: "save-copy", onclick: () => void download(button) },
    icon("action.download"),
    "Save a copy",
  );
  return button;
}

function removeDialog(damaged: boolean): void {
  const box = dialog(
    "Remove the vault from this browser?",
    h(
      "div",
      { class: "stack stack--16" },
      h(
        "ul",
        { class: "facts" },
        h(
          "li",
          null,
          icon("action.delete"),
          h("span", {
            text: "This browser's encrypted copy is deleted, with the Secret Key kept beside it and every login saved in the extension since the vault was added.",
          }),
        ),
        h(
          "li",
          null,
          icon("field.file"),
          h("span", { text: "The file you added it from is not changed. It does not hold the logins saved in this browser." }),
        ),
        h("li", null, icon("nav.settings"), h("span", { text: "The list of never-asked sites is cleared. The other settings are kept." })),
      ),
      h(
        "div",
        { class: "cluster cluster--12 cluster--wrap" },
        h("span", {
          class: "c-secondary t-body-sm grow",
          text: damaged ? "This copy is damaged. A saved copy is the same damaged file." : "To keep those logins, save a copy first.",
        }),
        saveCopy(),
      ),
    ),
    [
      h("button", { type: "button", class: "btn", autofocus: true, text: "Keep the vault", onclick: () => box.close() }),
      h("button", {
        type: "button",
        class: "btn btn--danger",
        text: "Remove the vault",
        onclick: async () => {
          await ask({ kind: "settings:remove" });
          box.close();
          await render();
          announce("Vault removed from this browser");
          root.querySelector("h1")?.focus();
        },
      }),
    ],
  );
}

function removeKeyDialog(): void {
  const box = dialog(
    "Remove the Secret Key from this browser?",
    h(
      "ul",
      { class: "facts" },
      h(
        "li",
        null,
        icon("action.lock"),
        h("span", {
          text: "Obsidian locks now. The vault stays in this browser, but it cannot be unlocked here until you enter the Secret Key again.",
        }),
      ),
      h(
        "li",
        null,
        icon("key.keyboard"),
        h("span", { text: "The extension never shows the key. Check that you still have your recovery kit before you remove it." }),
      ),
      h("li", null, icon("field.file"), h("span", { text: "The vault, the logins saved in it and your settings are not changed." })),
    ),
    [
      h("button", { type: "button", class: "btn", autofocus: true, text: "Keep the key", onclick: () => box.close() }),
      h("button", {
        type: "button",
        class: "btn btn--danger",
        text: "Remove the key",
        onclick: async () => {
          await ask({ kind: "settings:remove-key" });
          box.close();
          await render();
          announce("Secret Key removed from this browser. Obsidian is locked.");
          document.getElementById("enter-key")?.focus();
        },
      }),
    ],
  );
}

function keyLink(id: string): HTMLElement {
  return h("a", { class: "btn btn--primary", href: KEY_PAGE, id }, icon("key.keyboard"), ENTER_KEY);
}

function secretKeyRow(state: SettingsState): HTMLElement | null {
  if (!state.secretKey) return null;
  if (!state.secretKey.kept)
    return setting("Secret Key", "Not in this browser. The vault cannot be unlocked here until you enter it.", keyLink("enter-key"));
  const since = state.secretKey.since === null ? "Kept in this browser" : `Kept in this browser since ${day(state.secretKey.since)}`;
  return setting(
    "Secret Key",
    `${since}, next to the vault. It is not synced and not part of a saved copy. With it here, your master password alone unlocks the vault in this browser.`,
    h("button", {
      type: "button",
      class: "btn",
      "aria-haspopup": "dialog",
      id: "remove-key",
      text: "Remove the key",
      onclick: removeKeyDialog,
    }),
  );
}

function ownOfferRow(): HTMLElement {
  const offer = thisBrowsersOffer();
  const act: HTMLButtonElement = h(
    "button",
    { type: "button", class: "btn", id: "own-offer", onclick: () => followOwnOffer(offer, act) },
    h("span", { class: "btn__label", text: offer.action }),
  );
  return setting(offer.title, offer.opens ? offer.state : `${offer.state} ${offer.before}${offer.shown}${offer.after}`, act);
}

function sites(state: SettingsState): HTMLElement {
  const count = state.siteCount;
  if (!state.sites)
    return h("p", {
      class: "ext-sites__note",
      text:
        count === 0
          ? "No sites."
          : state.vault?.unreadable
            ? `${count} ${count === 1 ? "site" : "sites"}. Removing the vault clears this list.`
            : `${count} ${count === 1 ? "site" : "sites"}. Unlock Obsidian to see or change ${count === 1 ? "it" : "them"}.`,
    });
  if (!state.sites.length)
    return h("p", { class: "ext-sites__note", text: "No sites. To add one, open More options in a save prompt and choose Never ask." });
  const list = state.sites;
  return h(
    "ul",
    { class: "ext-sites", "aria-labelledby": "never-title" },
    list.map((site, at) =>
      h(
        "li",
        null,
        h("span", { class: "ident grow truncate", text: site }),
        h("button", {
          type: "button",
          class: "btn btn--quiet",
          "aria-label": `Ask again on ${site}`,
          text: "Ask again",
          onclick: async () => {
            await ask({ kind: "settings:ask-again", site });
            await render();
            announce(`Obsidian will offer to save on ${site} again`);
            (
              root.querySelectorAll<HTMLElement>(".ext-sites button")[Math.min(at, list.length - 2)] ??
              document.getElementById("never-title")
            )?.focus();
          },
        }),
      ),
    ),
  );
}

function vaultRows(state: SettingsState): HTMLElement[] {
  if (!state.vault)
    return [
      setting(
        "No vault in this browser",
        "Add your encrypted vault file to fill and save logins here.",
        h("a", { class: "btn btn--primary", href: "setup.html" }, icon("action.import"), "Add a vault file"),
      ),
    ];
  const added = state.vault.added === null ? "" : `Added ${day(state.vault.added)} · `;
  const damaged = state.vault.unreadable;
  const key = secretKeyRow(state);
  return [
    setting(
      "Encrypted vault file",
      damaged
        ? `${added}${size(state.vault.bytes)}. This copy is damaged. A saved copy is the same damaged file.`
        : `${added}${size(state.vault.bytes)}. Logins saved in the extension are in this copy only, until you save a copy.`,
      saveCopy(),
    ),
    ...(key ? [key] : []),
    setting(
      "Remove the vault from this browser",
      "Deletes this browser's copy. The file you added it from is not changed.",
      h("button", {
        type: "button",
        class: "btn",
        "aria-haspopup": "dialog",
        id: "remove",
        text: "Remove",
        onclick: () => removeDialog(damaged),
      }),
    ),
  ];
}

const render = latestOnly(() => ask<SettingsState>({ kind: "settings:state" }), draw);
let deletionChecked = false;

async function checkDeletion(): Promise<void> {
  await ask({ kind: "settings:deletion-status" });
  if (!document.querySelector("dialog[open]")) await render();
}

function draw(state: SettingsState): void {
  const active = document.activeElement?.id;
  const locked = !state.unlocked;
  const damaged = Boolean(state.vault?.unreadable);
  const { lockMinutes, clearSeconds, offer } = state.settings;
  root.replaceChildren(
    ...[
      h(
        "header",
        { class: "page__head" },
        h("p", { class: "lockup" }, h("span", { class: "sr-only", text: "Obsidian browser extension" })),
        h("h1", { class: "t-heading", tabindex: -1, text: "Settings" }),
      ),
      damaged &&
        h(
          "div",
          { class: "banner status--danger", role: "alert" },
          icon("status.danger"),
          h(
            "span",
            null,
            h("strong", { text: "The vault in this browser cannot be read." }),
            " The copy kept here is damaged, so Obsidian cannot be unlocked and these settings cannot be changed. Remove it under ",
            h("a", { href: `#g-${slug(VAULT_GROUP)}`, text: VAULT_GROUP }),
            ", then add your vault file again.",
          ),
        ),
      deletionBanner(
        state,
        () => {
          void ask({ kind: "settings:deletion-cancel" }).then(() => render());
        },
        () => void checkDeletion(),
        () => document.getElementById("save-copy")?.click(),
      ),
      locked &&
        !damaged &&
        h(
          "div",
          { class: "banner status--neutral", role: "status" },
          icon("action.lock"),
          state.hasVault
            ? state.secretKey && !state.secretKey.kept
              ? h(
                  "span",
                  null,
                  h("strong", { text: "Obsidian is locked." }),
                  " It cannot be unlocked until this browser has the Secret Key for its vault. ",
                  h("a", { href: KEY_PAGE, text: ENTER_KEY }),
                )
              : h(
                  "span",
                  null,
                  h("strong", { text: "Obsidian is locked." }),
                  " Unlock it from the toolbar popup to change these settings. This page never asks for your master password.",
                )
            : h(
                "span",
                null,
                h("strong", { text: "No vault in this browser." }),
                " Add a vault file and unlock it to change these settings.",
              ),
        ),
      h(
        "div",
        null,
        group(
          "Locking",
          setting(
            "Lock after no activity",
            "Counts time without any keyboard or pointer use on this computer. Obsidian also locks when the browser closes.",
            select("lock", LOCK, String(lockMinutes), locked, (value, text) =>
              change({ lockMinutes: Number(value) }, `Locks after ${text} without activity`),
            ),
            "lock",
          ),
        ),
        group(
          "Clipboard",
          setting(
            "Clear copied passwords and codes",
            "Empties the clipboard when the time is up, even if you have copied something else since. Usernames are not cleared.",
            select("clear", CLEAR, clearSeconds === null ? "never" : String(clearSeconds), locked, (value, text) =>
              change(
                { clearSeconds: value === "never" ? null : Number(value) },
                value === "never" ? "Copied passwords are not cleared" : `Clears copied passwords after ${text}`,
              ),
            ),
            "clear",
          ),
        ),
        h(
          "section",
          { "aria-labelledby": "g-saving", id: "saving" },
          h("h2", { class: "section-head", id: "g-saving", text: "Saving logins" }),
          setting(
            "Offer to save and update logins",
            "After you type a password and sign in, a prompt on the page offers to save a new login or a changed password. Some sign-ins get no prompt, for example when the browser filled the password or it was typed while shown. Save those with New login in the toolbar popup.",
            [
              locked && h("span", { class: "c-secondary t-body-sm", "aria-hidden": "true", text: offer ? "On" : "Off" }),
              h("input", {
                id: "offer",
                class: "switch",
                type: "checkbox",
                role: "switch",
                checked: offer,
                disabled: locked,
                "aria-describedby": "offer-desc",
                onchange: (event: Event) => {
                  const on = (event.target as HTMLInputElement).checked;
                  void change({ offer: on }, on ? "Save prompts on" : "Save prompts off");
                },
              }),
            ],
            "offer",
          ),
          ownOfferRow(),
          h("h3", { class: "ext-sites__title", id: "never-title", tabindex: -1, text: "Sites that are never asked" }),
          sites(state),
        ),
        group(VAULT_GROUP, ...vaultRows(state)),
        state.server &&
          !state.accountGone &&
          state.deletion?.dueAt == null &&
          group(
            "Account",
            setting(
              "Delete account",
              `Delete your account and vault from ${serverHost(state.server)} after 7 days.`,
              h("button", {
                type: "button",
                class: "btn",
                "aria-label": "Delete account",
                "aria-haspopup": "dialog",
                text: "Delete",
                disabled: locked,
                onclick: () => openDeleteAccountDialog(state, render, () => document.getElementById("save-copy")?.click()),
              }),
            ),
          ),
      ),
      h("p", { class: "c-tertiary t-label", text: `Obsidian browser extension ${chrome.runtime.getManifest().version}` }),
    ].filter((node): node is HTMLElement => Boolean(node)),
  );
  if (active) document.getElementById(active)?.focus();
  if (locked) deletionChecked = false;
  else if (state.server && !deletionChecked) {
    deletionChecked = true;
    void checkDeletion();
  }
}

chrome.runtime.onMessage.addListener((message: { kind?: string }) => {
  if (message?.kind === "state:changed" && !document.querySelector("dialog[open]")) void render();
});
addEventListener("focus", () => {
  if (!document.querySelector("dialog[open]")) void render();
});

void render();
