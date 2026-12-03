import { looksLikeStore, readStore, writeStore } from "../shared/store.ts";
import { announce, confirmButton, h, icon, mark } from "../shared/ui/ui.ts";

type State = "choose" | "adding" | "wrong-file" | "too-large" | "not-stored" | "added" | "existing";

const root = document.getElementById("setup") as HTMLElement;
const MAX_BYTES = 256 * 1024 * 1024;
const CLI_PATH = "~/.local/share/obsidian/vault.sqlite";

const size = (bytes: number) => (bytes >= 1048576 ? `${Math.round(bytes / 1048576)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`);

let picked: { name: string; size: string } | null = null;

const input = h("input", { type: "file", id: "file", "aria-labelledby": "file-label", hidden: true });

function errorText(state: State): (Node | string)[] | null {
  const name = h("strong", { class: "ident", text: picked?.name ?? "" });
  if (state === "wrong-file") return [name, " is not an Obsidian vault file. Nothing was added."];
  if (state === "too-large") return [name, ` is ${picked?.size}. A vault file is at most 256 MB. Nothing was added.`];
  if (state === "not-stored")
    return ["The browser could not store the vault. Its storage may be full or turned off for extensions. Nothing was added."];
  return null;
}

function facts(state: State): HTMLElement {
  return h(
    "section",
    { "aria-labelledby": "facts-title" },
    h("h2", { class: "section-head", id: "facts-title", text: "What adding a vault does" }),
    h(
      "ul",
      { class: "facts" },
      state !== "added" &&
        h(
          "li",
          null,
          icon("action.lock"),
          h("span", { text: "The file stays encrypted. Your master password is asked for in the toolbar popup only, never on this page." }),
        ),
      h(
        "li",
        null,
        icon("device.browser"),
        h("span", {
          text: "The browser keeps its own copy. Logins you save in the extension go into that copy, not into the file you chose.",
        }),
      ),
      h(
        "li",
        null,
        icon("state.offline"),
        h("span", { text: "This version does not sync. Changes made with the command-line tool do not reach the browser's copy." }),
      ),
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
      : [icon("action.import"), picked ? "Choose another file" : "Choose a file"]),
  );
  const copyPath: HTMLButtonElement = h(
    "button",
    {
      type: "button",
      class: "icon-btn icon-btn--sm ext-page__inline",
      "aria-label": "Copy the file path",
      "data-tip": "top-end",
      onclick: async () => {
        await navigator.clipboard.writeText(CLI_PATH);
        confirmButton(copyPath, "File path copied");
      },
    },
    icon("action.copy", 14),
  );
  return h(
    "div",
    { class: "stack stack--16" },
    h("p", {
      class: "c-secondary",
      text: "Choose the encrypted vault file made by the Obsidian command-line tool. This version of the extension cannot create a vault.",
    }),
    h(
      "div",
      { class: "field" },
      h("span", { class: "field__label", id: "file-label", text: "Vault file" }),
      h(
        "div",
        { class: "cluster cluster--12 cluster--wrap" },
        choose,
        h("span", { class: "ident c-secondary", id: "file-name", text: picked ? `${picked.name} · ${picked.size}` : "No file chosen" }),
        input,
      ),
      error && h("p", { class: "field__error", id: "file-error", role: "alert" }, icon("status.danger", 14), h("span", null, error)),
      h(
        "p",
        { class: "field__hint", id: "file-hint" },
        "Unless you moved it, the command-line tool keeps it at ",
        h("span", { class: "t-code", text: CLI_PATH }),
        " ",
        copyPath,
      ),
      state === "wrong-file" &&
        h("p", {
          class: "field__hint",
          text: "Exports from other password managers are not vault files. Import them with the command-line tool, then add the vault file here.",
        }),
    ),
  );
}

function added(): HTMLElement {
  return h(
    "div",
    { class: "stack stack--16" },
    h(
      "div",
      { class: "banner status--success", role: "status" },
      icon("status.success"),
      h("span", null, h("strong", { class: "ident", text: picked?.name ?? "" }), " was added to this browser."),
    ),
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
    ),
    h("p", { class: "c-secondary", text: "You can close this tab." }),
  );
}

function existing(): HTMLElement {
  return h(
    "div",
    { class: "stack stack--16" },
    h(
      "div",
      { class: "banner status--neutral", role: "status" },
      icon("status.info"),
      h("span", null, h("strong", { text: "This browser already has a vault." }), " Open Obsidian from the browser toolbar to unlock it."),
    ),
    h("p", {
      class: "c-secondary",
      text: "A browser profile holds one vault. To use a different file, remove the current vault in Settings first.",
    }),
    h(
      "div",
      null,
      h(
        "button",
        { type: "button", class: "btn", onclick: () => void chrome.runtime.openOptionsPage() },
        icon("nav.settings"),
        "Open settings",
      ),
    ),
  );
}

function render(state: State): void {
  root.replaceChildren(
    h(
      "header",
      { class: "page__head" },
      h("p", { class: "page__crumb ext-page__brand" }, mark(16), "Obsidian browser extension"),
      h("h1", {
        class: "t-heading",
        id: "title",
        tabindex: -1,
        text: state === "added" ? "Vault added" : "Add your vault to this browser",
      }),
    ),
    state === "added" ? added() : state === "existing" ? existing() : chooser(state),
    ...(state === "existing" ? [] : [facts(state)]),
  );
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
  try {
    await writeStore(bytes);
    await chrome.storage.local.set({ vaultAdded: Date.now() });
  } catch {
    return render("not-stored");
  }
  render("added");
  document.getElementById("title")?.focus();
  announce(`${file.name} was added to this browser`);
});

void readStore().then((bytes) => render(bytes ? "existing" : "choose"));
