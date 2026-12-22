import { checkSecretKey, Vault } from "obsidian-vault";
import type { SetupRequest } from "../shared/messages.ts";
import { loadModule } from "../shared/module.ts";
import { followOwnOffer, thisBrowsersOffer } from "../shared/own-offer.ts";
import {
  formatSecretKey,
  KEY_UNCHANGED,
  keyErrorText,
  NOTHING_ADDED,
  SECRET_KEY_SYMBOLS,
  secretKeySymbols,
  withPrefix,
} from "../shared/secret-key.ts";
import { ByteStore, looksLikeStore, readSecretKey, readStore, writePreference, writeSecretKey, writeStore } from "../shared/store.ts";
import { announce, confirmButton, h, icon, mark } from "../shared/ui/ui.ts";
import { ENTER_KEY, isUnreadable, UNREADABLE_CAUSE, UNREADABLE_LOSS, UNREADABLE_STEP } from "../shared/unlock.ts";

type State =
  | "choose"
  | "adding"
  | "wrong-file"
  | "too-large"
  | "unsupported"
  | "unreadable"
  | "not-stored"
  | "added"
  | "existing"
  | "stored-unreadable"
  | "key"
  | "key-saved";

const CHOOSING = new Set<State>(["choose", "adding", "wrong-file", "too-large", "unsupported", "unreadable", "not-stored"]);
const root = document.getElementById("setup") as HTMLElement;
const MAX_BYTES = 256 * 1024 * 1024;
const CLI_PATH = "~/.local/share/obsidian/vault.sqlite";
const KIT_LINE = "in your recovery kit, on the line that starts with Secret Key.";
const STORED_UNREADABLE_TITLE = "The vault in this browser cannot be read";

const size = (bytes: number) => (bytes >= 1048576 ? `${Math.round(bytes / 1048576)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`);

let picked: { name: string; size: string } | null = null;
let step: { account: string; bytes: Uint8Array | null; replacing: boolean } | null = null;
let withKey = false;

const input = h("input", { type: "file", id: "file", "aria-labelledby": "file-label", hidden: true });

function errorText(state: State): (Node | string)[] | null {
  const name = h("strong", { class: "ident", text: picked?.name ?? "" });
  if (state === "wrong-file") return [name, " is not an Obsidian vault file. Nothing was added."];
  if (state === "too-large") return [name, ` is ${picked?.size}. A vault file is at most 256 MB. Nothing was added.`];
  if (state === "unsupported")
    return [name, " is an Obsidian vault file, but this version of the extension cannot open it. Nothing was added."];
  if (state === "unreadable")
    return [name, " could not be read. The file is damaged or incomplete, or it is not an Obsidian vault file. Nothing was added."];
  if (state === "not-stored")
    return ["The browser could not store the vault. Its storage may be full or turned off for extensions. Nothing was added."];
  return null;
}

type Fact = [string, string];

const LOCK_FACT: Fact = [
  "action.lock",
  "The file stays encrypted. Your master password is asked for in the toolbar popup only, never on this page.",
];
const SYNC_FACT: Fact = [
  "state.offline",
  "This version does not sync. Changes made with the command-line tool do not reach the browser's copy.",
];

const KEY_FACTS: Fact[] = [
  [
    "key.keyboard",
    "This browser keeps the Secret Key next to the vault, so you enter it once. After that the toolbar popup asks for your master password only.",
  ],
  [
    "field.password",
    "With the key kept here, the vault in this browser is protected by your master password alone. The key is not synced, and no page you visit can read it.",
  ],
];

const FILE_FACTS: Fact[] = [
  ["device.browser", "The browser keeps its own copy. Logins you save in the extension go into that copy, not into the file you chose."],
  SYNC_FACT,
];

function facts(state: State): HTMLElement {
  const fromKit = step?.replacing === true || state === "key-saved";
  const rows: Fact[] = [
    ...(state === "added" || fromKit ? [] : [LOCK_FACT]),
    ...(step || fromKit || withKey ? KEY_FACTS : []),
    ...(fromKit ? [] : FILE_FACTS),
  ];
  return h(
    "section",
    { "aria-labelledby": "facts-title" },
    h("h2", {
      class: "section-head",
      id: "facts-title",
      text: fromKit ? "What keeping the key here does" : "What adding a vault does",
    }),
    h(
      "ul",
      { class: "facts" },
      rows.map(([glyph, text]) => h("li", null, icon(glyph), h("span", { text }))),
    ),
  );
}

function chooser(state: State): HTMLElement {
  const busy = state === "adding";
  const error = errorText(state);
  const choose = h(
    "button",
    {
      type: "button",
      class: "btn btn--primary",
      id: "choose",
      "aria-busy": String(busy),
      "aria-describedby": error ? "file-name file-error" : "file-name file-hint",
      onclick: () => {
        if (!busy) input.click();
      },
    },
    ...(busy
      ? [h("span", { class: "spinner" }), "Adding the vault"]
      : [icon("action.import", 20), h("span", { class: "btn__label", text: picked ? "Choose another file" : "Choose a file" })]),
  );
  const copyPath: HTMLButtonElement = h(
    "button",
    {
      type: "button",
      class: "icon-btn",
      "aria-label": "Copy the file path",
      "data-tip": "top-end",
      onclick: async () => {
        await navigator.clipboard.writeText(CLI_PATH);
        confirmButton(copyPath, "File path copied");
      },
    },
    icon("action.copy", 20),
  );
  const hint = {
    "wrong-file":
      "Exports from other password managers are not vault files. Import them with the command-line tool, then add the vault file here.",
    unsupported: "Update the extension, then add the file again. The file still opens with the command-line tool that made it.",
    unreadable:
      "If the command-line tool still opens your vault, choose the file from the path below. If it does not, restore the file from a backup.",
  }[state as string];
  return h(
    "div",
    { class: "setup" },
    h("p", {
      text: "Choose the encrypted vault file made by the Obsidian command-line tool. This version of the extension cannot create a vault.",
    }),
    h(
      "div",
      { class: "setup__file" },
      icon("field.file", 20),
      h("span", { id: "file-label", text: "Vault file" }),
      h("span", { class: "c-secondary", id: "file-name", text: picked ? `${picked.name} · ${picked.size}` : "No file chosen" }),
      choose,
      input,
    ),
    error && h("p", { class: "field__error", id: "file-error", role: "alert" }, icon("status.danger", 14), h("span", null, error)),
    hint && h("p", { class: "c-secondary", text: hint }),
    h("p", { class: "c-secondary", text: LOCK_FACT[1] }),
    h("div", { class: "setup__path", id: "file-hint" }, h("span", { class: "t-code", text: CLI_PATH }), copyPath),
    h("p", { class: "setup__note" }, icon("device.extension", 20), h("span", { text: SYNC_FACT[1] })),
  );
}

function lead(): (Node | string)[] {
  if (!step?.replacing)
    return [
      h("strong", { class: "ident", text: picked?.name ?? "" }),
      ` is protected by a master password and a Secret Key. The key is ${KIT_LINE}`,
    ];
  return [
    `The vault in this browser is protected by a master password and a Secret Key, and this browser does not have the key. It is ${KIT_LINE}`,
  ];
}

function keyStep(): HTMLElement {
  const adding = Boolean(step?.bytes);
  const label = adding ? "Add the vault" : "Save the Secret Key";
  const busyLabel = adding ? "Adding the vault" : "Saving the Secret Key";
  const count = h("span", { class: "count", id: "key-count", text: `0 / ${SECRET_KEY_SYMBOLS}` });
  const keyMessage = h("span", { id: "key-error-text" });
  const error = h("p", { class: "field__error", id: "key-error", role: "alert", hidden: true }, icon("status.danger", 14), keyMessage);
  const key: HTMLInputElement = h("input", {
    class: "key-input",
    id: "secret-key",
    type: "text",
    autocomplete: "off",
    spellcheck: "false",
    autocapitalize: "characters",
    placeholder: "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX",
    "aria-describedby": "key-hint",
    oninput: () => {
      key.value = formatSecretKey(key.value);
      count.textContent = `${secretKeySymbols(key.value)} / ${SECRET_KEY_SYMBOLS}`;
      keyMessage.textContent = "";
      error.hidden = true;
      key.removeAttribute("aria-invalid");
      key.setAttribute("aria-describedby", "key-hint");
    },
  });
  const submit = h(
    "button",
    { type: "submit", class: "btn btn--primary", id: "key-submit" },
    ...(adding ? [icon("action.import")] : []),
    label,
  );
  const refuse = (text: string) => {
    keyMessage.textContent = text;
    error.hidden = false;
    key.setAttribute("aria-invalid", "true");
    key.setAttribute("aria-describedby", "key-hint key-error");
    key.focus();
  };
  return h(
    "form",
    {
      class: "stack stack--16",
      novalidate: true,
      onsubmit: async (event: SubmitEvent) => {
        event.preventDefault();
        if (!step || submit.getAttribute("aria-busy") === "true") return;
        const tail = step.bytes ? NOTHING_ADDED : KEY_UNCHANGED;
        if (secretKeySymbols(key.value) < SECRET_KEY_SYMBOLS || checkSecretKey(withPrefix(key.value), step.account) !== "ok")
          return refuse(keyErrorText(key.value, tail));
        submit.setAttribute("aria-busy", "true");
        submit.replaceChildren(h("span", { class: "spinner" }), busyLabel);
        await save(withPrefix(key.value), tail, refuse);
      },
    },
    h("p", { class: "c-secondary" }, ...lead()),
    h(
      "div",
      { class: "field" },
      h("div", { class: "cluster cluster--between" }, h("label", { class: "field__label", for: "secret-key", text: "Secret Key" }), count),
      h("div", { class: "input-box key-box" }, h("span", { class: "key-box__prefix", "aria-hidden": "true", text: "S1-" }), key),
      h("p", {
        class: "field__hint",
        id: "key-hint",
        text: "Starts with S1, then 32 characters in 8 groups. Hyphens are added for you, and O is read as zero.",
      }),
      error,
    ),
    h(
      "div",
      { class: "cluster cluster--12 cluster--wrap" },
      submit,
      step?.bytes
        ? h(
            "button",
            {
              type: "button",
              class: "btn",
              onclick: () => {
                step = null;
                render("choose");
                document.getElementById("choose")?.focus();
              },
            },
            "Choose another file",
          )
        : h(
            "button",
            { type: "button", class: "btn", onclick: () => void chrome.runtime.openOptionsPage() },
            icon("nav.settings"),
            "Open settings",
          ),
    ),
  );
}

function tellAdded(): Promise<unknown> {
  return chrome.runtime.sendMessage({ kind: "setup:added" } satisfies SetupRequest).catch(() => undefined);
}

async function save(key: string, tail: string, refuse: (text: string) => void): Promise<void> {
  const bytes = step?.bytes;
  try {
    if (bytes) await writeStore(bytes);
    await writeSecretKey(key);
    if (bytes) await writePreference("vaultAdded", Date.now());
  } catch {
    if (bytes) return render("not-stored");
    return refuse(`The browser could not store the Secret Key.${tail}`);
  }
  if (bytes) await tellAdded();
  step = null;
  withKey = Boolean(bytes);
  render(withKey ? "added" : "key-saved");
  document.getElementById("title")?.focus();
  announce(
    withKey
      ? `${picked?.name ?? "The vault"} was added to this browser, with its Secret Key`
      : "This browser now keeps the Secret Key for its vault",
  );
}

function banner(state: State): HTMLElement {
  if (state === "key-saved") return h("span", { text: "This browser now keeps the Secret Key for its vault." });
  const name = h("strong", { class: "ident", text: picked?.name ?? "" });
  return withKey
    ? h("span", null, name, " was added to this browser, with its Secret Key.")
    : h("span", null, name, " was added to this browser.");
}

function ownOfferStep(): HTMLElement {
  const offer = thisBrowsersOffer();
  const act: HTMLButtonElement = offer.opens
    ? h("button", { type: "button", class: "link-btn", text: offer.shown, onclick: () => followOwnOffer(offer, act) })
    : h(
        "button",
        {
          type: "button",
          class: "icon-btn icon-btn--sm ext-page__inline",
          "aria-label": offer.action,
          "data-tip": "top-end",
          onclick: () => followOwnOffer(offer, act),
        },
        icon("action.copy", 14),
      );
  return h(
    "li",
    { id: "own-offer" },
    h("span", { class: "count", "aria-hidden": "true", text: "3" }),
    h(
      "span",
      null,
      `${offer.step} ${offer.before}`,
      ...(offer.opens ? [act] : [h("span", { class: "t-code", text: offer.shown }), " ", act]),
      offer.after,
    ),
  );
}

function added(state: State): HTMLElement {
  return h(
    "div",
    { class: "stack stack--16" },
    h("div", { class: "banner status--success", role: "status" }, icon("status.success"), banner(state)),
    h("h2", { class: "sr-only", text: "Next steps" }),
    h(
      "ol",
      { class: "facts" },
      h(
        "li",
        null,
        h("span", { class: "count", "aria-hidden": "true", text: "1" }),
        h(
          "span",
          null,
          "Click the Obsidian icon ",
          h("img", { class: "ext-page__icon", src: "icons/locked-16.png", width: 16, height: 16, alt: "" }),
          " in the browser toolbar. If it is not there, open the browser's Extensions menu and pin Obsidian.",
        ),
      ),
      h(
        "li",
        null,
        h("span", { class: "count", "aria-hidden": "true", text: "2" }),
        h("span", { text: "Enter your master password in the popup that opens. This page never asks for it." }),
      ),
      state === "added" && ownOfferStep(),
    ),
    h("p", { class: "c-secondary", text: "You can close this tab." }),
  );
}

function existing(damaged: boolean): HTMLElement {
  return h(
    "div",
    { class: "stack stack--16" },
    damaged
      ? h(
          "div",
          { class: "banner status--danger", role: "alert" },
          icon("status.danger"),
          h("span", null, h("strong", { text: UNREADABLE_CAUSE }), " No password or Secret Key can unlock it."),
        )
      : h(
          "div",
          { class: "banner status--neutral", role: "status" },
          icon("status.info"),
          h(
            "span",
            null,
            h("strong", { text: "This browser already has a vault." }),
            " Open Obsidian from the browser toolbar to unlock it.",
          ),
        ),
    h("p", {
      class: "c-secondary",
      text: damaged
        ? `${UNREADABLE_STEP} ${UNREADABLE_LOSS}`
        : "A browser profile holds one vault. To use a different file, remove the current vault in Settings first.",
    }),
    h(
      "div",
      null,
      h(
        "button",
        { type: "button", class: damaged ? "btn btn--primary" : "btn", onclick: () => void chrome.runtime.openOptionsPage() },
        icon("nav.settings"),
        "Open settings",
      ),
    ),
  );
}

function title(state: State): string {
  if (step) return "Enter the Secret Key for this vault";
  if (state === "key-saved") return "Secret Key saved";
  if (state === "added") return "Vault added";
  if (state === "stored-unreadable") return STORED_UNREADABLE_TITLE;
  return "Add your vault to this browser";
}

function body(state: State): HTMLElement {
  if (step) return keyStep();
  if (state === "existing" || state === "stored-unreadable") return existing(state === "stored-unreadable");
  return added(state);
}

function render(state: State): void {
  const choosing = !step && CHOOSING.has(state);
  document.body.classList.toggle("setup-choose", choosing);
  if (choosing) {
    root.replaceChildren(
      h("span", { class: "mark", "aria-hidden": "true" }),
      h("h1", { class: "t-heading", id: "title", tabindex: -1, text: title(state) }),
      chooser(state),
    );
    return;
  }
  root.replaceChildren(
    h(
      "header",
      { class: "page__head" },
      h("p", { class: "page__crumb ext-page__brand" }, mark(16), "Obsidian browser extension"),
      h("h1", { class: "t-heading", id: "title", tabindex: -1, text: title(state) }),
    ),
    body(state),
    ...(state === "existing" || state === "stored-unreadable" ? [] : [facts(state)]),
  );
}

function askForKey(account: string, bytes: Uint8Array | null, replacing: boolean): void {
  step = { account, bytes, replacing };
  render("key");
  document.getElementById("title")?.focus();
}

input.addEventListener("change", async () => {
  const file = input.files?.[0];
  input.value = "";
  if (!file) return;
  picked = { name: file.name, size: size(file.size) };
  if (file.size > MAX_BYTES) return render("too-large");
  render("adding");
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!looksLikeStore(bytes)) return render("wrong-file");
  if (await readStore()) return render("existing");
  await loadModule();
  let shape: { needsSecretKey: boolean; account: string | null };
  try {
    shape = JSON.parse(Vault.describe(new ByteStore(bytes)));
  } catch (error) {
    const reason = (error as Error).message;
    return render(reason === "unsupported" || reason === "unreadable" ? reason : "wrong-file");
  }
  if (shape.needsSecretKey && shape.account) return askForKey(shape.account, bytes, false);
  try {
    await writeStore(bytes);
    await writePreference("vaultAdded", Date.now());
  } catch {
    return render("not-stored");
  }
  await tellAdded();
  render("added");
  document.getElementById("title")?.focus();
  announce(`${file.name} was added to this browser`);
});

async function start(): Promise<void> {
  const wanted = new URLSearchParams(location.search).get("step");
  const bytes = await readStore();
  if (!bytes) return render("choose");
  await loadModule();
  let shape: { needsSecretKey: boolean; account: string | null };
  try {
    shape = JSON.parse(Vault.describe(new ByteStore(bytes)));
  } catch (error) {
    if (!isUnreadable(error)) return render("existing");
    document.title = `${STORED_UNREADABLE_TITLE} · Obsidian`;
    return render("stored-unreadable");
  }
  if (wanted !== "key" && wanted !== "replace") return render("existing");
  if (!shape.needsSecretKey || !shape.account) return render("existing");
  if (wanted === "key" && (await readSecretKey())) return render("existing");
  document.title = `${ENTER_KEY} · Obsidian`;
  askForKey(shape.account, null, true);
}

void start();
