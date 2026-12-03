import type {
  Candidate,
  Detail,
  DetailField,
  Generated,
  GeneratorOptions,
  PopupRequest,
  PopupState,
  VaultInfo,
} from "../shared/messages.ts";
import { DEFAULT_GENERATOR } from "../shared/messages.ts";
import { announce, confirmButton, flash, h, icon, mark, menu, roving, setSecret, strength, tile } from "../shared/ui/ui.ts";

interface ListResponse {
  host: string | null;
  items: Candidate[];
  vaults: VaultInfo[];
}

const root = document.getElementById("popup") as HTMLElement;
const S: {
  view: "list" | "locked" | "empty" | "detail" | "generator";
  query: string;
  vault: string | null;
  detail: Detail | null;
  host: string | null;
} = {
  view: "list",
  query: "",
  vault: null,
  detail: null,
  host: null,
};

chrome.runtime.connect({ name: "popup" });

function ask<T>(request: PopupRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

const iconButton = (glyph: string, label: string, attrs: Record<string, unknown> = {}) =>
  h("button", { type: "button", class: "icon-btn", "aria-label": label, "data-tip": "end", ...attrs }, icon(glyph));

const elsewhere = (item: Candidate) => (item.host && !item.fills && S.host ? ` · for ${item.host}, not this site` : "");

async function copy(item: Candidate, field: "username" | "password" | "totp"): Promise<string> {
  const value =
    field === "username"
      ? (item.username ?? "")
      : field === "password"
        ? await ask<string>({ kind: "popup:reveal", vault: item.vault, id: item.id, field: "password" })
        : (await ask<{ code: string }>({ kind: "popup:totp", vault: item.vault, id: item.id })).code;
  await navigator.clipboard.writeText(value);
  if (field !== "username") await ask({ kind: "popup:copied" });
  return { username: "Username copied", password: "Password copied", totp: "One-time code copied" }[field] + elsewhere(item);
}

async function fill(item: Candidate): Promise<boolean> {
  const done = await ask<boolean>({ kind: "popup:fill", vault: item.vault, id: item.id });
  if (done) window.close();
  return done;
}

async function show(view: typeof S.view): Promise<void> {
  S.view = view;
  await render();
  (root.querySelector<HTMLElement>("[autofocus]") ?? root.querySelector<HTMLElement>("h1"))?.focus();
}

async function openDetail(item: Candidate): Promise<void> {
  const response = await ask<{ host: string | null; detail: Detail }>({ kind: "popup:detail", vault: item.vault, id: item.id });
  S.detail = response.detail;
  S.host = response.host;
  await show("detail");
}

function rowFor(item: Candidate, suggested: boolean): HTMLElement {
  const sub = item.username ?? item.host ?? "";
  const main = h(
    "button",
    {
      type: "button",
      class: `row${suggested ? " row--two" : ""}`,
      "aria-label": suggested ? `Fill ${item.title}, ${sub}, on ${S.host}` : `Open ${item.title}, ${sub}`,
    },
    tile(item.title),
    h(
      "span",
      { class: "row__body" },
      h("span", { class: "row__title", text: item.title }),
      h("span", { class: "row__sub ident", text: suggested && item.host && item.host !== S.host ? `${sub} · ${item.host}` : sub }),
    ),
    h("span", { class: "row__meta" }),
  );
  const subLine = () => main.querySelector(".row__sub");
  main.addEventListener("click", async () => {
    if (!suggested) return openDetail(item);
    if (!(await fill(item))) flash(subLine(), "Could not fill on this page");
  });
  const act = (glyph: string, label: string, run: () => Promise<string> | undefined) =>
    h(
      "button",
      {
        type: "button",
        class: "icon-btn icon-btn--sm",
        tabindex: -1,
        "aria-label": label,
        "data-tip": "top-end",
        onclick: async () => {
          const result = run();
          if (result) flash(subLine(), await result);
        },
      },
      icon(glyph, 14),
    );
  return h(
    "li",
    { class: "popup-row" },
    main,
    h(
      "span",
      { class: "popup-row__actions" },
      item.username && act("field.username", "Copy username", () => copy(item, "username")),
      item.hasPassword && act("action.copy", "Copy password", () => copy(item, "password")),
      item.hasTotp && act("field.totp", "Copy one-time code", () => copy(item, "totp")),
      act("chevron.right", "Open details", () => {
        void openDetail(item);
        return undefined;
      }),
    ),
  );
}

function group(title: string, items: Candidate[], suggested: boolean, strong?: string | null): HTMLElement | null {
  if (!items.length) return null;
  const id = `g-${title.replace(/\W+/g, "-")}`;
  return h(
    "section",
    { "aria-labelledby": id },
    h("h2", { id, class: "group-head" }, title, strong && h("strong", { class: "ident", text: strong })),
    h(
      "ul",
      null,
      items.map((item) => rowFor(item, suggested)),
    ),
  );
}

function pickVault(id: string | null): void {
  S.vault = id;
  void render();
}

async function renderList(): Promise<void> {
  const list = h("div", { class: "popup__scroll", id: "results" });
  const search = h("input", {
    type: "text",
    role: "searchbox",
    "aria-label": "Search items",
    placeholder: "Search items",
    value: S.query,
    autofocus: true,
    autocomplete: "off",
    spellcheck: "false",
  });
  let current: Candidate[] = [];
  let sync: ((active?: Element | null) => void) | undefined;

  async function paint(): Promise<void> {
    const response = await ask<ListResponse | { locked: true }>({ kind: "popup:list", query: S.query, vault: S.vault });
    if ("locked" in response) return show("locked");
    S.host = response.host;
    current = response.items;
    const suggested = S.query ? [] : current.filter((item) => item.fills);
    const others = current.filter((item) => !suggested.includes(item));
    list.replaceChildren(
      ...[
        !S.query &&
          !suggested.length &&
          S.host &&
          h(
            "div",
            { class: "empty" },
            h("p", { class: "empty__title" }, "No saved login for ", h("span", { class: "ident", text: S.host })),
          ),
        group("Suggested for ", suggested, true, S.host),
        S.query &&
          !current.length &&
          h(
            "div",
            { class: "empty" },
            h("p", { class: "empty__title", text: `No items match "${S.query}".` }),
            h(
              "div",
              null,
              h("button", {
                type: "button",
                class: "btn",
                text: "Clear search",
                onclick: () => {
                  S.query = "";
                  search.value = "";
                  void paint();
                  search.focus();
                },
              }),
            ),
          ),
        S.query
          ? group(`${current.length} ${current.length === 1 ? "result" : "results"}`, others, false)
          : group("All items", others, false),
      ].filter((node): node is HTMLElement => Boolean(node)),
    );
    sync?.();
    return undefined;
  }

  search.addEventListener("input", () => {
    S.query = search.value;
    void paint();
  });
  const rows = () => [...list.querySelectorAll<HTMLElement>(".popup-row .row")];
  search.addEventListener("keydown", (event) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      rows()[0]?.focus();
    } else if (event.key === "Enter") {
      event.preventDefault();
      rows()[0]?.click();
    } else if (event.key === "Escape" && S.query) {
      event.preventDefault();
      S.query = "";
      search.value = "";
      void paint();
    }
  });
  list.addEventListener("keydown", (event) => {
    const row = (event.target as Element).closest(".row");
    if (!row) return;
    const index = rows().indexOf(row as HTMLElement);
    const ordered = [...current.filter((item) => !S.query && item.fills), ...current.filter((item) => S.query || !item.fills)];
    const item = ordered[index];
    if (!item) return;
    const mod = event.ctrlKey || event.metaKey;
    const subLine = row.querySelector(".row__sub");
    const run = (field: "username" | "password" | "totp") => {
      event.preventDefault();
      void copy(item, field).then((text) => flash(subLine, text));
    };
    if (event.key === "ArrowUp" && index === 0) {
      event.preventDefault();
      search.focus();
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      void openDetail(item);
    } else if (mod && event.key.toLowerCase() === "c" && item.hasPassword) run("password");
    else if (mod && event.key.toLowerCase() === "b" && item.username) run("username");
    else if (mod && event.key.toLowerCase() === "t" && item.hasTotp) run("totp");
    else if (event.key.length === 1 && !mod) search.focus();
  });

  const vaults = (await ask<ListResponse | { locked: true }>({ kind: "popup:list", query: "", vault: null })) as ListResponse;
  const filter = vaults.vaults?.length > 1;
  const vault = vaults.vaults?.find((entry) => entry.id === S.vault);
  root.replaceChildren(
    h(
      "header",
      { class: "popup__bar" },
      h("h1", { class: "sr-only", text: "Obsidian" }),
      h("div", { class: "input-box" }, icon("action.search"), search),
      filter &&
        iconButton("action.filter", vault ? `Vault: ${vault.name}` : "Vault: all vaults", {
          "aria-haspopup": "menu",
          "aria-expanded": "false",
          onclick: (event: MouseEvent) =>
            menu(
              event.currentTarget as HTMLElement,
              [
                { label: "All vaults", checked: !S.vault, onSelect: () => pickVault(null) },
                ...vaults.vaults.map((entry) => ({
                  label: entry.name,
                  checked: S.vault === entry.id,
                  onSelect: () => pickVault(entry.id),
                })),
              ],
              "Show items from",
              "end",
            ),
        }),
      iconButton("action.lock", "Lock", {
        onclick: async () => {
          await ask({ kind: "popup:lock" });
          void show("locked");
        },
      }),
    ),
    list,
    h(
      "footer",
      { class: "popup__foot" },
      h("button", { type: "button", class: "btn", onclick: () => void show("generator") }, icon("nav.generator", 14), "Generator"),
    ),
  );
  sync = roving(list, ".popup-row .row");
  await paint();
}

function renderLocked(state: PopupState): void {
  const error = h(
    "p",
    { class: "field__error", hidden: true, role: "alert" },
    icon("status.danger", 14),
    h("span", { text: "That password did not unlock this vault." }),
  );
  const input = h("input", {
    id: "pw",
    type: "password",
    class: "t-secret",
    autofocus: true,
    autocomplete: "current-password",
    spellcheck: "false",
  });
  const reveal = h(
    "button",
    {
      type: "button",
      class: "icon-btn",
      "aria-label": "Show master password",
      "aria-pressed": "false",
      "aria-controls": "pw",
      onclick: () => {
        const shown = input.type === "password";
        input.type = shown ? "text" : "password";
        reveal.setAttribute("aria-pressed", String(shown));
        reveal.setAttribute("aria-label", `${shown ? "Hide" : "Show"} master password`);
        reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal"));
      },
    },
    icon("action.reveal"),
  );
  const submit = h("button", { type: "submit", class: "btn btn--primary btn--block", text: state.pending ? "Unlock and save" : "Unlock" });
  const timer = h("span", { class: "tnum", role: "timer" });
  if (state.pending) {
    let left = state.pending.secondsLeft;
    const tick = () => {
      timer.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
      left = Math.max(0, left - 1);
    };
    tick();
    setInterval(tick, 1000);
  }
  root.replaceChildren(
    h(
      "form",
      {
        class: "popup__locked",
        novalidate: true,
        onsubmit: async (event: SubmitEvent) => {
          event.preventDefault();
          submit.disabled = true;
          submit.setAttribute("aria-busy", "true");
          const ok = input.value ? await ask<boolean>({ kind: "popup:unlock", password: input.value }) : false;
          submit.disabled = false;
          submit.removeAttribute("aria-busy");
          if (ok) {
            input.value = "";
            return show("list");
          }
          error.hidden = false;
          input.setAttribute("aria-invalid", "true");
          input.focus();
        },
      },
      mark(32),
      h("div", { class: "stack stack--4" }, h("h1", { class: "t-heading", tabindex: -1, text: "Obsidian is locked" })),
      state.pending &&
        h(
          "div",
          { class: "banner status--info", role: "status" },
          icon("state.pending"),
          h(
            "span",
            null,
            "A login for ",
            h("strong", { class: "ident", text: state.pending.host }),
            " is waiting to be saved. It is held in memory for ",
            timer,
            " more and dropped if you close this popup.",
          ),
        ),
      h(
        "div",
        { class: "field" },
        h("label", { class: "field__label", for: "pw", text: "Master password" }),
        h("div", { class: "input-box" }, input, reveal),
        error,
      ),
      h("div", { class: "stack stack--8" }, submit),
      h("p", {
        class: "c-secondary t-label",
        text: "The extension only asks for your master password here in the toolbar popup, never inside a page you are visiting.",
      }),
    ),
  );
}

function renderEmpty(): void {
  root.replaceChildren(
    h(
      "div",
      { class: "popup__locked" },
      mark(32),
      h("h1", { class: "t-heading", tabindex: -1, text: "No vault in this browser" }),
      h("p", { class: "c-secondary", text: "Open an Obsidian vault file to use it in this browser." }),
      h("button", {
        type: "button",
        class: "btn btn--primary btn--block",
        text: "Open a vault file",
        onclick: () => void chrome.tabs.create({ url: chrome.runtime.getURL("setup.html") }).then(() => window.close()),
      }),
    ),
  );
}

const LABELS: Record<string, string> = {
  username: "Username",
  email: "Email",
  password: "Password",
  url: "Website",
  totp: "One-time code",
  note: "Note",
};
const label = (field: DetailField) => LABELS[field.name] ?? field.name.charAt(0).toUpperCase() + field.name.slice(1);

function fieldRow(detail: Detail, field: DetailField): HTMLElement {
  const noun = label(field).toLowerCase();
  const id = `field-${field.name.replace(/\W+/g, "-")}`;
  const value = h("span", { id, class: "ident" });
  const copyButton = h(
    "button",
    {
      type: "button",
      class: "icon-btn",
      "aria-label": `Copy ${noun}`,
      "data-tip": "top-end",
      onclick: async () => {
        const text =
          field.type === "totp"
            ? (await ask<{ code: string }>({ kind: "popup:totp", vault: detail.vault, id: detail.id })).code
            : field.concealed
              ? await ask<string>({ kind: "popup:reveal", vault: detail.vault, id: detail.id, field: field.name })
              : (field.value ?? "");
        await navigator.clipboard.writeText(text);
        if (field.concealed) await ask({ kind: "popup:copied" });
        confirmButton(copyButton, `${label(field)} copied`);
      },
    },
    icon("action.copy"),
  );
  const actions: HTMLElement[] = [copyButton];
  if (field.type === "totp") {
    const tickTotp = async () => {
      const code = await ask<{ code: string; secondsRemaining: number }>({ kind: "popup:totp", vault: detail.vault, id: detail.id });
      value.textContent = `${code.code.slice(0, 3)} ${code.code.slice(3)}`;
      value.title = `${code.secondsRemaining} s left`;
    };
    value.className = "tnum";
    void tickTotp();
    setInterval(tickTotp, 1000);
  } else if (field.concealed) {
    setSecret(value, null);
    const reveal = h(
      "button",
      {
        type: "button",
        class: "icon-btn",
        "aria-label": `Show ${noun}`,
        "aria-pressed": "false",
        "aria-controls": id,
        "data-tip": "top-end",
        onclick: async () => {
          const shown = reveal.getAttribute("aria-pressed") !== "true";
          setSecret(
            value,
            shown ? await ask<string>({ kind: "popup:reveal", vault: detail.vault, id: detail.id, field: field.name }) : null,
          );
          reveal.setAttribute("aria-pressed", String(shown));
          reveal.setAttribute("aria-label", `${shown ? "Hide" : "Show"} ${noun}`);
          reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal"));
        },
      },
      icon("action.reveal"),
    );
    actions.unshift(reveal);
  } else {
    value.textContent = field.value ?? "";
  }
  return h(
    "div",
    { class: "field-row" },
    h("dt", { class: "field-row__label", text: label(field) }),
    h("dd", { class: `field-row__value${field.name === "note" ? " field-row__value--note" : ""}` }, value),
    h("dd", { class: "field-row__actions" }, actions),
  );
}

function renderDetail(): void {
  const item = S.detail;
  if (!item) return;
  const fillButton = h(
    "button",
    { type: "button", class: "btn btn--primary btn--block" },
    icon("action.fill"),
    h("span", { class: "btn__label", text: `Fill on ${S.host}` }),
  );
  fillButton.addEventListener("click", async () => {
    if (!(await fill(item))) announce("Could not fill on this page");
  });
  const fields = item.fields.filter((field) => field.concealed || field.type === "totp" || field.value);
  root.replaceChildren(
    h(
      "header",
      { class: "popup__bar" },
      iconButton("action.back", "Back to list", { "data-tip": "start", onclick: () => void show("list") }),
      tile(item.title, 20),
      h("h1", { tabindex: -1, text: item.title }),
    ),
    h(
      "div",
      { class: "popup__scroll popup__scroll--padded" },
      h(
        "div",
        { class: "detail__top" },
        h("p", {
          class: "cluster c-secondary t-label",
          text: `${item.vaultName} · ${item.type.charAt(0).toUpperCase()}${item.type.slice(1)}`,
        }),
        !item.fills &&
          item.host &&
          S.host &&
          h(
            "div",
            { class: "banner status--warning", role: "note" },
            icon("status.warning"),
            h(
              "span",
              null,
              "For ",
              h("strong", { class: "ident", text: item.host }),
              ", not ",
              h("strong", { class: "ident", text: S.host }),
              ". Fill is off here; copying still works.",
            ),
          ),
        item.fills &&
          item.host !== S.host &&
          h(
            "p",
            { class: "c-secondary t-label" },
            "Saved for ",
            h("span", { class: "ident", text: item.host }),
            ". Same site as this tab.",
          ),
        item.fills && fillButton,
      ),
      h(
        "section",
        null,
        h(
          "dl",
          { class: "fields" },
          fields.map((field) => fieldRow(item, field)),
        ),
      ),
    ),
  );
}

function renderGenerator(): void {
  const options: GeneratorOptions = { ...DEFAULT_GENERATOR };
  const output = h("output", { class: "secret generator__value", "aria-label": "Generated password" });
  const meter = h("span");
  const controls = h("div", { class: "stack stack--8" });
  let current = "";

  async function roll(): Promise<void> {
    const result = await ask<Generated>({ kind: "generate", options });
    current = result.value;
    setSecret(output, current);
    meter.replaceChildren(strength(result.bits));
  }

  const range = (text: string, key: "length" | "words", min: number, max: number) => {
    const id = `gen-${key}`;
    const value = h("span", { class: "tnum", text: String(options[key]) });
    return h(
      "div",
      { class: "stack stack--4" },
      h("div", { class: "cluster cluster--between t-body-sm" }, h("label", { for: id, text }), value),
      h("input", {
        id,
        class: "slider",
        type: "range",
        min,
        max,
        value: options[key],
        oninput: (event: Event) => {
          options[key] = Number((event.target as HTMLInputElement).value);
          value.textContent = String(options[key]);
          void roll();
        },
      }),
    );
  };
  const toggle = (text: string, key: "uppercase" | "digits" | "symbols" | "capitalize" | "includeDigit") => {
    const id = `gen-${key}`;
    return h(
      "div",
      { class: "option option--between t-body-sm" },
      h("label", { for: id, text }),
      h("input", {
        id,
        class: "switch",
        type: "checkbox",
        role: "switch",
        checked: options[key],
        onchange: (event: Event) => {
          options[key] = (event.target as HTMLInputElement).checked;
          void roll();
        },
      }),
    );
  };
  const renderControls = () =>
    controls.replaceChildren(
      ...(options.kind === "password"
        ? [
            range("Length", "length", 8, 64),
            toggle("Uppercase letters", "uppercase"),
            toggle("Digits", "digits"),
            toggle("Symbols", "symbols"),
          ]
        : [range("Words", "words", 3, 10), toggle("Capitalise words", "capitalize"), toggle("Include a number", "includeDigit")]),
    );
  const kinds = h(
    "div",
    { class: "segmented", role: "radiogroup", "aria-label": "Generator type" },
    (
      [
        ["password", "Random characters"],
        ["passphrase", "Passphrase"],
      ] as const
    ).map(([id, text]) =>
      h(
        "label",
        null,
        h("input", {
          type: "radio",
          name: "gen-kind",
          value: id,
          checked: options.kind === id,
          onchange: () => {
            options.kind = id;
            renderControls();
            void roll();
          },
        }),
        text,
      ),
    ),
  );
  const copyButton = h(
    "button",
    { type: "button", class: "icon-btn icon-btn--sm", "aria-label": "Copy password", "data-tip": "top-end" },
    icon("action.copy", 14),
  );
  copyButton.addEventListener("click", async () => {
    await navigator.clipboard.writeText(current);
    await ask({ kind: "popup:copied" });
    confirmButton(copyButton, "Generated password copied");
  });
  renderControls();
  void roll();
  root.replaceChildren(
    h(
      "header",
      { class: "popup__bar" },
      iconButton("action.back", "Back to list", { "data-tip": "start", onclick: () => void show("list") }),
      h("h1", { tabindex: -1, text: "Generator" }),
    ),
    h(
      "div",
      { class: "popup__scroll popup__scroll--padded" },
      h(
        "div",
        { class: "generator stack" },
        h(
          "div",
          { class: "well generator__well" },
          output,
          h(
            "div",
            { class: "cluster cluster--between" },
            meter,
            h(
              "div",
              { class: "cluster cluster--4" },
              h(
                "button",
                {
                  type: "button",
                  class: "icon-btn icon-btn--sm",
                  "aria-label": "Generate another",
                  "data-tip": "top",
                  onclick: () => void roll(),
                },
                icon("action.regenerate", 14),
              ),
              copyButton,
            ),
          ),
        ),
        kinds,
        controls,
      ),
    ),
  );
}

async function render(): Promise<void> {
  const state = await ask<PopupState>({ kind: "popup:state" });
  if (!state.hasVault) S.view = "empty";
  else if (!state.unlocked) S.view = "locked";
  else if (S.view === "locked" || S.view === "empty") S.view = "list";
  if (S.view === "empty") renderEmpty();
  else if (S.view === "locked") renderLocked(state);
  else if (S.view === "detail") renderDetail();
  else if (S.view === "generator") renderGenerator();
  else await renderList();
}

root.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && (S.view === "detail" || S.view === "generator") && !document.querySelector(":popover-open"))
    void show("list");
});

void show("list");
