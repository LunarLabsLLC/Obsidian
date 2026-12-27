import { deletionBanner } from "../settings/delete-account.ts";
import { latestOnly } from "../settings/latest.ts";
import type {
  Candidate,
  CopyField,
  Detail,
  DetailField,
  DetailResponse,
  Generated,
  GeneratorOptions,
  ListResponse,
  PopupRequest,
  PopupState,
} from "../shared/messages.ts";
import { DEFAULT_GENERATOR } from "../shared/messages.ts";
import { CHOICE_NOTICE_TAIL, DIFFERENT_FROM_EACH_LOGIN, PASSWORD_USED_ON } from "../shared/notice.ts";
import { isIpAddress, parseSiteUrl } from "../shared/site/site.ts";
import { announce, confirmButton, dialog, flash, h, icon, mark, menu, roving, setSecret, strength, tile } from "../shared/ui/ui.ts";
import {
  ENTER_KEY,
  ENTER_KEY_AGAIN,
  KEY_PAGE,
  KEY_REPLACE_PAGE,
  NO_KEY_ONCE,
  NO_KEY_TEXT,
  NO_KEY_TITLE,
  REFUSED_WITH_KEY_TEXT,
  UNREADABLE_CAUSE,
  UNREADABLE_LOSS,
  UNREADABLE_STEP,
  UNREADABLE_TITLE,
  type UnlockResult,
  WRONG_PASSWORD_TEXT,
} from "../shared/unlock.ts";
import {
  addressLabel,
  asText,
  clock,
  copyNote,
  droppedNote,
  headingLabel,
  heldSpoken,
  ipAddressLine,
  offNote,
  type Part,
  portDecides,
  reach,
  savedNotice,
  siteOf,
  tabLabel,
  unfilledNote,
  WAITING_HEAD,
  WAITING_MIDDLE,
  WAITING_TAIL,
  waitingSpoken,
} from "./wording.ts";

const root = document.getElementById("popup") as HTMLElement;
const S: {
  view: "list" | "locked" | "empty" | "detail" | "generator" | "new";
  query: string;
  vault: string | null;
  detail: Detail | null;
  host: string | null;
  scheme: string | null;
  port: string | null;
  unfilled: Candidate | null;
} = {
  view: "list",
  query: "",
  vault: null,
  detail: null,
  host: null,
  scheme: null,
  port: null,
  unfilled: null,
};

chrome.runtime.connect({ name: "popup" });

function ask<T>(request: PopupRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

const iconButton = (glyph: string, label: string, attrs: Record<string, unknown> = {}, size = 20) =>
  h("button", { type: "button", class: "icon-btn", "aria-label": label, "data-tip": "end", ...attrs }, icon(glyph, size));

const backButton = (onclick: () => void) =>
  h("button", { type: "button", class: "btn popup__back", "aria-label": "Back to list", onclick }, icon("chevron.left", 20), "Back");

const parts = (list: Part[], tag: "span" | "strong" = "span") =>
  list.map((part) =>
    typeof part === "string" ? part : "ident" in part ? h(tag, { class: "ident", text: part.ident }) : h("strong", { text: part.name }),
  );
const tabAddress = () => ({ host: S.host ?? "", scheme: S.scheme, port: S.port });
const itemAddress = (item: Candidate) => ({ host: item.host ?? "", port: item.port, exact: item.exact, url: item.url });
const fillTarget = (item: Candidate) => tabLabel(tabAddress(), portDecides(itemAddress(item)));
const fillLabel = (item: Candidate) => {
  const target = fillTarget(item);
  const site = siteOf(S.host ?? "");
  const at = target.lastIndexOf(site);
  return h("span", { class: "btn__label" }, `Fill on ${target.slice(0, at)}`, h("strong", { text: site }), target.slice(at + site.length));
};
const linkButton = (text: string, onclick: () => void) => h("button", { type: "button", class: "link-btn", text, onclick });
const openSettings = () => void chrome.runtime.openOptionsPage().then(() => window.close());
const settingsButton = () => iconButton("nav.settings", "Settings", { "data-tip": "top-end", onclick: openSettings });

async function copied(item?: { vault: string; id: string }): Promise<string> {
  const seconds = await ask<number | null>({ kind: "popup:copied", vault: item?.vault, id: item?.id });
  if (seconds === null) return "";
  return seconds < 60 ? ` for ${seconds} s` : ` for ${seconds / 60} min`;
}

function showCopyNote(note: Part[] | null, row: HTMLElement): void {
  document.getElementById("copy-note")?.remove();
  if (!note) return;
  const shown = Date.now();
  const el = h(
    "div",
    { id: "copy-note", class: "banner status--warning popup__dock", role: "note" },
    icon("status.warning"),
    h("span", null, parts(note, "strong")),
    iconButton(
      "action.close",
      "Dismiss",
      {
        class: "icon-btn icon-btn--sm",
        "data-tip": "top-end",
        onclick: () => {
          if (Date.now() - shown < 500) return;
          el.remove();
          (row.isConnected ? row : root.querySelector<HTMLElement>("[role=searchbox]"))?.focus();
        },
      },
      16,
    ),
  );
  document.getElementById("results")?.after(el);
  row.scrollIntoView({ block: "nearest" });
}

async function copy(item: Candidate, field: CopyField, row: HTMLElement): Promise<void> {
  const value =
    field === "username"
      ? (item.username ?? "")
      : field === "password"
        ? await ask<string>({ kind: "popup:reveal", vault: item.vault, id: item.id, field: "password" })
        : (await ask<{ code: string }>({ kind: "popup:totp", vault: item.vault, id: item.id })).code;
  await navigator.clipboard.writeText(value);
  const done =
    { username: "Username copied", password: "Password copied", totp: "Code copied" }[field] +
    (field === "username" ? "" : await copied(item));
  const note = copyNote(item, tabAddress());
  flash(row.querySelector(".row__sub"), done, note ? `${done}. ${asText(note)}` : done);
  showCopyNote(note, row);
}

async function fill(item: Candidate): Promise<boolean> {
  const done = await ask<boolean>({ kind: "popup:fill", vault: item.vault, id: item.id });
  if (done) window.close();
  else {
    document.getElementById("unfilled")?.remove();
    S.unfilled = item;
    announce(unfilledNote(item));
  }
  return done;
}

function unfilledNotice(item: Candidate, listed: boolean): HTMLElement {
  return h(
    "div",
    { id: "unfilled", class: `banner status--warning${listed ? " popup__notice" : ""}`, role: "note" },
    icon("status.warning"),
    h("span", { text: unfilledNote(item) }),
  );
}

async function show(view: typeof S.view): Promise<void> {
  S.view = view;
  await render();
  (root.querySelector<HTMLElement>("[autofocus]") ?? root.querySelector<HTMLElement>("h1"))?.focus();
}

async function openDetail(item: Candidate): Promise<void> {
  const response = await ask<DetailResponse>({ kind: "popup:detail", vault: item.vault, id: item.id });
  S.detail = response.detail;
  S.host = response.host;
  S.scheme = response.scheme;
  S.port = response.port;
  await show("detail");
}

function rowFor(item: Candidate, suggested: boolean): HTMLElement {
  const sub = item.username ?? item.host ?? "";
  const main = h(
    "button",
    {
      type: "button",
      class: `row${suggested ? " row--two" : ""}`,
      "aria-label": suggested ? `Fill ${item.title}, ${sub}, on ${fillTarget(item)}` : `Open ${item.title}, ${sub}`,
    },
    tile(item.title, item.host),
    h(
      "span",
      { class: "row__body" },
      h("span", { class: "row__title", text: item.title }),
      h("span", { class: "row__sub ident", text: suggested && item.host && item.host !== S.host ? `${sub} · ${item.host}` : sub }),
    ),
    h("span", { class: "row__meta" }),
  );
  main.addEventListener("click", async () => {
    if (!suggested) return openDetail(item);
    if (await fill(item)) return;
    const results = document.getElementById("results");
    results?.prepend(unfilledNotice(item, true));
    results?.scrollTo(0, 0);
  });
  const act = (glyph: string, label: string, run: () => unknown, more = "") =>
    h(
      "button",
      { type: "button", class: `icon-btn icon-btn--sm${more}`, tabindex: -1, "aria-label": label, "data-tip": "top-end", onclick: run },
      icon(glyph, 18),
    );
  return h(
    "li",
    { class: "popup-row" },
    main,
    h(
      "span",
      { class: "popup-row__actions" },
      item.username && act("field.username", "Copy username", () => copy(item, "username", main), " popup-row__more"),
      item.hasPassword && act("action.copy", "Copy password", () => copy(item, "password", main)),
      item.hasTotp && act("field.totp", "Copy one-time code", () => copy(item, "totp", main), " popup-row__more"),
      act("chevron.right", "Open details", () => openDetail(item)),
    ),
  );
}

function group(title: string, items: Candidate[], suggested: boolean, strong?: string | null): HTMLElement | null {
  if (!items.length) return null;
  const id = `g-${title.replace(/\W+/g, "-")}`;
  return h(
    "section",
    { "aria-labelledby": id },
    h(
      "h2",
      { id, class: "group-head" },
      strong ? [icon("field.url"), h("span", { class: "sr-only", text: title }), h("strong", { class: "ident", text: strong })] : title,
    ),
    h(
      "ul",
      null,
      items.map((item) => rowFor(item, suggested)),
    ),
  );
}

function notice(response: ListResponse): HTMLElement | null {
  const close = (text: string) => {
    announce(text);
    void render().then(() => root.querySelector<HTMLElement>("[role=searchbox]")?.focus());
  };
  const shown = response.notice;
  if (shown?.kind === "saved")
    return h(
      "div",
      { class: "banner status--success popup__notice", role: "status" },
      icon("status.success"),
      h(
        "span",
        null,
        ...parts(savedNotice(shown), "strong"),
        linkButton("Undo", () => void ask<boolean>({ kind: "popup:undo" }).then(() => close("Removed the saved login"))),
      ),
    );
  if (shown?.kind === "save-waiting")
    return h(
      "div",
      { class: "banner status--info popup__notice", role: "status" },
      icon("status.info"),
      h(
        "span",
        null,
        "The login for ",
        h("strong", { class: "ident", text: shown.host }),
        " is not saved yet. The page now asks whether to save it.",
      ),
    );
  if (shown?.kind === "already-saved")
    return h(
      "div",
      { class: "banner status--info popup__notice", role: "status" },
      icon("status.info"),
      h("span", null, h("strong", { text: shown.title }), " is already saved. Nothing was changed."),
    );
  if (shown?.kind === "update-choice")
    return h(
      "div",
      { class: "banner status--info popup__notice", role: "status" },
      icon("status.info"),
      h("span", null, PASSWORD_USED_ON, h("strong", { class: "ident", text: shown.host }), DIFFERENT_FROM_EACH_LOGIN, CHOICE_NOTICE_TAIL),
    );
  if (shown?.kind === "updated")
    return h(
      "div",
      { class: "banner status--success popup__notice", role: "status" },
      icon("status.success"),
      h(
        "span",
        null,
        "Password updated in ",
        h("strong", { text: shown.title }),
        ". ",
        linkButton("Undo", () => void ask<boolean>({ kind: "popup:undo" }).then(() => close("Put the saved password back"))),
      ),
    );
  if (shown?.kind === "update")
    return h(
      "div",
      { class: "banner status--info popup__notice", role: "status" },
      icon("status.info"),
      h(
        "span",
        null,
        h("strong", { text: shown.title }),
        " is already saved with a different password. Nothing was changed. The page now asks whether to update it.",
      ),
    );
  const site = response.never;
  if (site)
    return h(
      "div",
      { class: "banner status--neutral popup__notice", role: "note" },
      icon("action.mute"),
      h(
        "span",
        null,
        "Not offering to save logins on ",
        h("strong", { class: "ident", text: site }),
        ". ",
        linkButton(
          "Ask again",
          () => void ask<boolean>({ kind: "popup:ask-again" }).then(() => close(`Obsidian will offer to save on ${site} again`)),
        ),
      ),
    );
  return null;
}

function pickVault(id: string | null): void {
  S.vault = id;
  void render();
}

let deletionChecked = false;

function showDeletion(state: Pick<PopupState, "server" | "deletion" | "accountGone">, list: HTMLElement): void {
  if (!list.isConnected) return;
  document.getElementById("account-deletion")?.remove();
  const check = () =>
    void ask<Pick<PopupState, "server" | "deletion" | "accountGone"> & { error: string | null }>({ kind: "popup:deletion-status" }).then(
      (next) => {
        if (!next.error) showDeletion(next, list);
      },
    );
  const banner = deletionBanner(
    state,
    () => void ask({ kind: "popup:deletion-cancel" }).then(check),
    check,
    () => void chrome.runtime.openOptionsPage(),
  );
  if (banner) {
    banner.id = "account-deletion";
    list.before(banner);
  }
  if (state.server && !deletionChecked) {
    deletionChecked = true;
    check();
  }
}

async function renderList(state: PopupState): Promise<void> {
  const list = h("div", { class: "popup__scroll", id: "results" });
  const dock = h("div", { class: "popup__fill", hidden: true });
  const search = h("input", {
    type: "text",
    role: "searchbox",
    "aria-label": "Search logins",
    "aria-keyshortcuts": "/",
    placeholder: "Search logins",
    value: S.query,
    autofocus: true,
    autocomplete: "off",
    spellcheck: "false",
  });
  let shown: Candidate[] = [];
  let sync: ((active?: Element | null) => void) | undefined;

  const paint = latestOnly(() => ask<ListResponse | { locked: true }>({ kind: "popup:list", query: S.query, vault: S.vault }), draw);

  function draw(response: ListResponse | { locked: true }): void {
    if ("locked" in response) return void show("locked");
    S.host = response.host;
    S.scheme = response.scheme;
    S.port = response.port;
    const current = response.items;
    const suggested = S.query ? [] : current.filter((item) => item.fills);
    const others = current.filter((item) => !suggested.includes(item));
    const recent = S.query
      ? []
      : response.recent
          .map((key) => others.find((item) => `${item.vault}:${item.id}` === key))
          .filter((item): item is Candidate => Boolean(item))
          .slice(0, 3);
    const rest = others.filter((item) => !recent.includes(item));
    shown = [...suggested, ...recent, ...rest];
    const [first] = suggested;
    dock.hidden = !first;
    dock.replaceChildren(
      ...(first
        ? [
            h(
              "button",
              {
                type: "button",
                class: "btn btn--primary btn--block",
                "aria-label": `Fill on ${fillTarget(first)} with ${first.title}`,
                onclick: () => rows()[0]?.click(),
              },
              icon("action.fill", 20),
              fillLabel(first),
            ),
          ]
        : []),
    );
    list.replaceChildren(
      ...[
        !S.query && S.unfilled && unfilledNotice(S.unfilled, true),
        !S.query && notice(response),
        !S.query &&
          !suggested.length &&
          S.host &&
          h(
            "div",
            { class: "empty" },
            h("p", { class: "empty__title" }, "No saved login for ", h("span", { class: "ident", text: headingLabel(tabAddress()) })),
            response.missed &&
              h("p", {
                id: "missed",
                class: "c-secondary t-body-sm",
                text: "Obsidian made no offer to save the password entered here. It offers only a password that was hidden both while you typed or pasted it and when you signed in.",
              }),
            h(
              "div",
              null,
              h(
                "button",
                { type: "button", class: "btn btn--primary", onclick: () => void show("new") },
                icon("action.add"),
                "New login for this site",
              ),
            ),
          ),
        group("Suggested for ", suggested, true, S.host && headingLabel(tabAddress())),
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
          : group("Recently used", recent, false),
        !S.query && group("All items", rest, false),
      ].filter((node): node is HTMLElement => Boolean(node)),
    );
    sync?.();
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
    const item = shown[index];
    if (!item) return;
    const mod = event.ctrlKey || event.metaKey;
    const run = (field: CopyField) => {
      event.preventDefault();
      void copy(item, field, row as HTMLElement);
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
      h("h1", { class: "popup__brand" }, h("span", { class: "sr-only", text: "Obsidian" })),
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
    h(
      "div",
      { class: "popup__search" },
      h(
        "div",
        { class: "input-box" },
        icon("action.search", 20),
        search,
        h("kbd", { class: "kbd", "aria-hidden": "true", text: "/" }),
        iconButton("action.add", "New login", { class: "icon-btn search-key", onclick: () => void show("new") }),
      ),
    ),
    list,
    dock,
    h(
      "footer",
      { class: "popup__foot" },
      h("button", { type: "button", class: "btn", onclick: () => void show("generator") }, icon("nav.generator", 18), "Generator"),
      settingsButton(),
    ),
  );
  showDeletion(state, list);
  sync = roving(list, ".popup-row .row");
  await paint();
}

function keyPage(page: string): void {
  void chrome.tabs.create({ url: chrome.runtime.getURL(page) }).then(() => window.close());
}

function renderNoKey(): void {
  root.replaceChildren(
    h(
      "div",
      { class: "popup__locked" },
      mark(64),
      h(
        "div",
        { class: "stack stack--4" },
        h("h1", { class: "t-heading", tabindex: -1, text: NO_KEY_TITLE }),
        h("p", { class: "c-secondary", text: NO_KEY_TEXT }),
      ),
      h(
        "button",
        { type: "button", class: "btn btn--primary btn--block", autofocus: true, onclick: () => keyPage(KEY_PAGE) },
        icon("key.keyboard"),
        ENTER_KEY,
      ),
      h("p", { class: "c-secondary t-label", text: NO_KEY_ONCE }),
    ),
    h("footer", { class: "popup__foot popup__foot--end" }, settingsButton()),
  );
}

function renderUnreadable(): void {
  root.replaceChildren(
    h(
      "div",
      { class: "popup__locked" },
      mark(64),
      h("h1", { class: "t-heading", tabindex: -1, text: UNREADABLE_TITLE }),
      h(
        "div",
        { class: "banner status--danger", role: "alert" },
        icon("status.danger"),
        h("span", null, h("strong", { text: UNREADABLE_CAUSE }), " No password can unlock it."),
      ),
      h("p", { class: "c-secondary", text: UNREADABLE_STEP }),
      h(
        "button",
        { type: "button", class: "btn btn--primary btn--block", autofocus: true, onclick: openSettings },
        icon("nav.settings"),
        "Open settings",
      ),
      h("p", { class: "c-secondary t-label", text: UNREADABLE_LOSS }),
    ),
  );
}

function renderLocked(state: PopupState): void {
  if (state.unreadable) {
    renderUnreadable();
    return;
  }
  if (state.needsSecretKey) {
    renderNoKey();
    return;
  }
  let error = h("p", { hidden: true });
  let edited = false;
  const replaceKey = h("button", {
    type: "button",
    class: "btn btn--quiet btn--block",
    hidden: true,
    text: ENTER_KEY_AGAIN,
    onclick: () => keyPage(KEY_REPLACE_PAGE),
  });
  const input = h("input", {
    id: "pw",
    type: "password",
    class: "t-secret",
    placeholder: "Master password",
    autofocus: true,
    autocomplete: "current-password",
    spellcheck: "false",
    oninput: () => {
      edited = true;
      if (error.hidden) return;
      error.hidden = true;
      error.replaceChildren();
      replaceKey.hidden = true;
      input.removeAttribute("aria-invalid");
      input.removeAttribute("aria-describedby");
    },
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
        reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal", 20));
      },
    },
    icon("action.reveal", 20),
  );
  const submit = h("button", { type: "submit", class: "btn btn--primary btn--block" }, icon("key.enter", 20), "Unlock");
  const timer = h("span", { class: "tnum", role: "timer" });
  const { pending } = state;
  const waiting =
    pending &&
    h(
      "div",
      { class: "banner status--info" },
      icon("state.pending"),
      h("span", null, WAITING_HEAD, h("strong", { class: "ident", text: pending.host }), WAITING_MIDDLE, timer, WAITING_TAIL),
    );
  if (pending && waiting) {
    let left = pending.secondsLeft;
    timer.textContent = clock(left);
    announce(waitingSpoken(pending.host, left));
    const ticking = setInterval(() => {
      if (!timer.isConnected) return clearInterval(ticking);
      left = Math.max(0, left - 1);
      timer.textContent = clock(left);
      const spoken = heldSpoken(pending.host, left);
      if (spoken) announce(spoken);
      if (left > 0) return;
      clearInterval(ticking);
      waiting.replaceChildren(icon("status.info"), h("span", null, parts(droppedNote(pending.host), "strong")));
    }, 1000);
  }
  root.replaceChildren(
    h(
      "form",
      {
        class: "popup__locked popup__unlock",
        novalidate: true,
        onsubmit: async (event: SubmitEvent) => {
          event.preventDefault();
          edited = false;
          submit.disabled = true;
          submit.setAttribute("aria-busy", "true");
          const { result, close } = input.value
            ? await ask<{ result: UnlockResult; close: boolean }>({ kind: "popup:unlock", password: input.value })
            : { result: "wrong-password" as const, close: false };
          const rejected = result === "wrong-password" || result === "refused-with-key";
          if (rejected && !edited && error.hidden && document.activeElement !== input) {
            input.focus();
            await new Promise((resolve) => setTimeout(resolve, 120));
          }
          submit.disabled = false;
          submit.removeAttribute("aria-busy");
          if (result === "cancelled") {
            input.value = "";
            return show("list");
          }
          if (result === "unlocked") {
            input.value = "";
            if (close) return window.close();
            return show("list");
          }
          if (result === "needs-secret-key" || result === "unreadable") {
            (result === "unreadable" ? renderUnreadable : renderNoKey)();
            root.querySelector<HTMLElement>("[autofocus]")?.focus();
            return;
          }
          if (edited) return;
          const text = result === "refused-with-key" ? REFUSED_WITH_KEY_TEXT : WRONG_PASSWORD_TEXT;
          const repeated = error.textContent === text;
          if (repeated && document.activeElement !== input) return input.focus();
          const needsAlert = repeated || location.protocol === "moz-extension:";
          const next = h(
            "p",
            { class: "field__error", id: "password-error", role: needsAlert ? "alert" : null },
            icon("status.danger", 14),
            h("span", { text }),
          );
          error.replaceWith(next);
          error = next;
          input.setAttribute("aria-invalid", "true");
          input.setAttribute("aria-describedby", error.id);
          requestAnimationFrame(() => {
            requestAnimationFrame(() => {
              if (next.isConnected && !next.hidden) replaceKey.hidden = result !== "refused-with-key";
            });
          });
        },
      },
      h("div", { class: "popup__logo" }, mark(76), h("span", { class: "wordmark", "aria-hidden": "true" })),
      h("h1", { class: "sr-only", tabindex: -1, text: "Obsidian is locked" }),
      waiting,
      h(
        "div",
        { class: "field" },
        h("label", { class: "sr-only", for: "pw", text: "Master password" }),
        h("div", { class: "input-box" }, input, reveal),
        error,
      ),
      h("div", { class: "stack stack--8" }, submit, replaceKey),
      h("p", {
        class: "c-secondary",
        text: "The extension only asks for your master password here in the toolbar popup, never inside a page you are visiting.",
      }),
    ),
    h("footer", { class: "popup__foot popup__foot--end" }, settingsButton()),
  );
}

function renderEmpty(): void {
  root.replaceChildren(
    h(
      "div",
      { class: "popup__locked" },
      mark(64),
      h(
        "div",
        { class: "stack stack--4" },
        h("h1", { class: "t-heading", tabindex: -1, text: "No vault in this browser" }),
        h("p", { class: "c-secondary", text: "Add your encrypted vault file to fill and save logins here." }),
      ),
      h(
        "button",
        {
          type: "button",
          class: "btn btn--primary btn--block",
          autofocus: true,
          onclick: () => void chrome.tabs.create({ url: chrome.runtime.getURL("setup.html") }).then(() => window.close()),
        },
        icon("action.import"),
        "Add a vault file",
      ),
      h("p", {
        class: "c-secondary t-label",
        text: "This version of the extension cannot create a vault. Make one with the Obsidian command-line tool, then add its file here.",
      }),
    ),
    h("footer", { class: "popup__foot popup__foot--end" }, settingsButton()),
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

function showWebsite(value: HTMLElement, url: string): void {
  const [, host, path] = url.match(/^https:\/\/([^/?#]+)(.*)$/i) ?? ["", url, ""];
  value.replaceChildren(host, path === "/" ? "" : h("span", { class: "c-secondary", text: path }));
}

interface Code {
  code: string;
  secondsRemaining: number;
  period: number;
}

function codeRow(detail: Detail, value: HTMLElement): { timer: HTMLElement; setShown: (shown: boolean) => void } {
  const left = h("span", { class: "tnum" });
  const timer = h("span", { class: "timer", role: "img" }, left);
  let shown = false;
  const tick = async () => {
    const { code, secondsRemaining, period } = await ask<Code>({ kind: "popup:totp", vault: detail.vault, id: detail.id });
    left.textContent = String(secondsRemaining);
    timer.setAttribute("aria-label", `${secondsRemaining} seconds left`);
    timer.style.setProperty("--left", String(secondsRemaining / period));
    if (shown) value.textContent = `${code.slice(0, 3)} ${code.slice(3)}`;
  };
  const setShown = (next: boolean) => {
    shown = next;
    value.classList.toggle("secret--masked", !shown);
    if (shown) return void tick();
    value.replaceChildren(h("span", { "aria-hidden": "true", text: "••• •••" }), h("span", { class: "sr-only", text: "Hidden" }));
  };
  value.classList.add("field-row__code", "tnum");
  setShown(false);
  void tick();
  const ticking = setInterval(() => {
    if (!value.isConnected) return clearInterval(ticking);
    void tick();
  }, 1000);
  return { timer, setShown };
}

function fieldRow(detail: Detail, field: DetailField): HTMLElement {
  const noun = field.name === "totp" ? "one-time code" : label(field).toLowerCase();
  const id = `field-${field.name.replace(/\W+/g, "-")}`;
  const value = h("span", { id, class: "ident" });
  const code = field.type === "totp" ? codeRow(detail, value) : null;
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
        const clears = field.concealed ? await copied(field.name === "password" || field.type === "totp" ? detail : undefined) : "";
        confirmButton(copyButton, `${field.type === "totp" ? "Code" : label(field)} copied${clears}`);
      },
    },
    icon("action.copy", 20),
  );
  const actions: HTMLElement[] = [copyButton];
  if (code || field.concealed) {
    if (!code) setSecret(value, null);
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
          if (code) code.setShown(shown);
          else
            setSecret(
              value,
              shown ? await ask<string>({ kind: "popup:reveal", vault: detail.vault, id: detail.id, field: field.name }) : null,
            );
          reveal.setAttribute("aria-pressed", String(shown));
          reveal.setAttribute("aria-label", `${shown ? "Hide" : "Show"} ${noun}`);
          reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal", 20));
        },
      },
      icon("action.reveal", 20),
    );
    actions.unshift(reveal);
  } else if (field.name === "url") {
    showWebsite(value, field.value ?? "");
  } else {
    value.textContent = field.value ?? "";
  }
  return h(
    "div",
    { class: "field-row" },
    h("dt", { class: "field-row__label", text: label(field) }),
    h("dd", { class: `field-row__value${field.name === "note" ? " field-row__value--note" : ""}` }, value, code?.timer),
    h("dd", { class: "field-row__actions" }, actions),
  );
}

function renderDetail(): void {
  const item = S.detail;
  if (!item) return;
  const fillButton = h("button", { type: "button", class: "btn btn--primary btn--block" }, icon("action.fill", 20), fillLabel(item));
  fillButton.addEventListener("click", async () => {
    if (!(await fill(item))) fillButton.after(unfilledNotice(item, false));
  });
  const fields = item.fields.filter((field) => field.concealed || field.type === "totp" || field.value);
  const kind = `${item.type.charAt(0).toUpperCase()}${item.type.slice(1)}`;
  const sameSite = Boolean(item.host && S.host && siteOf(item.host) === siteOf(S.host));
  const ipAddressItem = Boolean(item.host && isIpAddress(item.host));
  const exact =
    item.host && ipAddressItem
      ? h("p", { class: "c-secondary t-label", id: "exact-desc" }, parts(ipAddressLine({ host: item.host, port: item.port })))
      : item.host
        ? h(
            "div",
            { class: "popup__option" },
            h("label", { for: "exact", text: "Fill on this exact address only" }),
            h("input", {
              id: "exact",
              class: "switch",
              type: "checkbox",
              role: "switch",
              checked: item.exact,
              "aria-describedby": "exact-desc",
              onchange: async (event: Event) => {
                const on = (event.target as HTMLInputElement).checked;
                const response = await ask<DetailResponse>({
                  kind: "popup:exact",
                  vault: item.vault,
                  id: item.id,
                  exact: on,
                });
                S.detail = response.detail;
                S.host = response.host;
                S.scheme = response.scheme;
                S.port = response.port;
                renderDetail();
                document.getElementById("exact")?.focus();
                announce(
                  on
                    ? `Fills on ${addressLabel({ host: item.host ?? "", port: item.port })} only`
                    : `Fills on any address at ${siteOf(item.host ?? "")}`,
                );
              },
            }),
            h("p", { class: "c-secondary", id: "exact-desc" }, parts(reach({ host: item.host, port: item.port }, item.exact))),
          )
        : null;
  root.replaceChildren(
    h(
      "header",
      { class: "popup__bar" },
      backButton(() => void show("list")),
      h("p", { class: "popup__kind", text: kind }),
    ),
    h(
      "div",
      { class: "popup__scroll popup__scroll--padded" },
      h(
        "div",
        { class: "detail__top" },
        h(
          "div",
          { class: "popup__identity" },
          tile(item.title, item.host, 48),
          h(
            "div",
            null,
            h("h1", { tabindex: -1, text: item.title }),
            h("p", { class: "c-secondary", text: `${item.vaultName} · ${kind}` }),
          ),
        ),
        !item.fills &&
          item.host &&
          S.host &&
          !sameSite &&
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
        !item.fills &&
          sameSite &&
          h(
            "div",
            { class: "banner status--neutral", role: "note" },
            icon("status.info"),
            h("span", null, parts(offNote(itemAddress(item), tabAddress()), "strong")),
          ),
        item.fills &&
          item.host !== S.host &&
          h(
            "p",
            { class: "c-secondary t-label" },
            "Saved for ",
            h("span", { class: "ident", text: item.host }),
            ". Same site as this tab (",
            h("span", { class: "ident", text: siteOf(S.host ?? "") }),
            ").",
          ),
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
      exact,
    ),
    item.fills ? h("div", { class: "popup__fill" }, fillButton, S.unfilled && unfilledNotice(item, false)) : "",
  );
}

let leaveForm: (() => void) | null = null;

async function renderNew(): Promise<void> {
  const response = await ask<ListResponse | { locked: true }>({ kind: "popup:list", query: "", vault: null });
  if ("locked" in response) return show("locked");
  const host = response.host ?? "";
  let vault = response.vaults.find((entry) => entry.id === S.vault) ?? response.vaults[0];
  let dirty = false;
  const leave = () => {
    if (!dirty) return void show("list");
    const box = dialog("Discard this login?", h("p", { class: "c-secondary", text: "What you typed has not been saved." }), [
      h("button", { type: "button", class: "btn", autofocus: true, text: "Keep editing", onclick: () => box.close() }),
      h("button", {
        type: "button",
        class: "btn btn--danger",
        text: "Discard",
        onclick: () => {
          box.close();
          void show("list");
        },
      }),
    ]);
  };
  leaveForm = leave;
  const field = (id: string, text: string, value: string, attrs: Record<string, unknown> = {}) =>
    h(
      "div",
      { class: "field" },
      h("label", { class: "field__label", for: id, text }),
      h("input", { class: "input", id, type: "text", value, autocomplete: "off", spellcheck: "false", ...attrs }),
    );
  const password = h("input", {
    id: "new-password",
    type: "password",
    class: "t-secret",
    autocomplete: "off",
    spellcheck: "false",
  });
  const error = h(
    "p",
    { class: "field__error", id: "new-password-error", hidden: true, role: "alert" },
    icon("status.danger", 14),
    h("span", { text: "Enter a password, or generate one." }),
  );
  const clearPasswordError = () => {
    password.removeAttribute("aria-invalid");
    password.removeAttribute("aria-describedby");
    error.hidden = true;
  };
  password.addEventListener("input", () => {
    if (password.value) clearPasswordError();
  });
  const reveal = h(
    "button",
    {
      type: "button",
      class: "icon-btn",
      "aria-label": "Show password",
      "aria-pressed": "false",
      "aria-controls": "new-password",
      "data-tip": "top-end",
    },
    icon("action.reveal"),
  );
  const showPassword = (shown: boolean) => {
    password.type = shown ? "text" : "password";
    reveal.setAttribute("aria-pressed", String(shown));
    reveal.setAttribute("aria-label", `${shown ? "Hide" : "Show"} password`);
    reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal"));
  };
  reveal.addEventListener("click", () => showPassword(password.type === "password"));
  const generate = h("button", {
    type: "button",
    class: "btn",
    text: "Generate",
    onclick: async () => {
      const result = await ask<Generated>({ kind: "generate", options: DEFAULT_GENERATOR });
      password.value = result.value;
      dirty = true;
      showPassword(true);
      clearPasswordError();
      announce(`Password generated, ${result.value.length} characters`);
    },
  });
  const urlError = h(
    "p",
    { class: "field__error", id: "new-url-error", hidden: true, role: "alert" },
    icon("status.danger", 14),
    h("span", { text: "Enter a website address, such as example.com, or leave this empty." }),
  );
  const hint = h("p", { class: "field__hint t-label", id: "new-url-hint" });
  const paintHint = () => {
    const typed = website.value.trim();
    const site = parseSiteUrl(typed);
    hint.hidden = !urlError.hidden || Boolean(typed && !site);
    if (!urlError.hidden) website.setAttribute("aria-describedby", urlError.id);
    else if (!hint.hidden) website.setAttribute("aria-describedby", hint.id);
    else website.removeAttribute("aria-describedby");
    hint.replaceChildren(
      ...(site
        ? parts(reach({ host: site.host, port: site.port || null }, false))
        : ["Without a website, this login is never suggested for filling."]),
    );
  };
  const website = h("input", {
    class: "input ident",
    id: "new-url",
    type: "url",
    value: host ? `${response.scheme}//${host}${response.port ? `:${response.port}` : ""}` : "",
    autocomplete: "off",
    spellcheck: "false",
    oninput: () => {
      if (!website.value.trim() || parseSiteUrl(website.value.trim())) {
        urlError.hidden = true;
        website.removeAttribute("aria-invalid");
      }
      paintHint();
    },
  });
  const picker = h("button", { type: "button", class: "btn btn--start btn--block", "aria-haspopup": "menu", "aria-expanded": "false" });
  const paintVault = () =>
    picker.replaceChildren(h("span", { class: "grow", text: `Save to ${vault?.name ?? ""}` }), icon("chevron.updown", 14));
  paintVault();
  picker.addEventListener("click", () =>
    menu(
      picker,
      response.vaults.map((entry) => ({
        label: entry.name,
        checked: entry === vault,
        onSelect: () => {
          vault = entry;
          paintVault();
        },
      })),
      "Save to vault",
    ),
  );
  const submit = h("button", { type: "submit", class: "btn btn--primary" }, icon("action.confirm", 18), "Save");
  const form = h(
    "form",
    {
      class: "popup__form",
      novalidate: true,
      oninput: () => {
        dirty = true;
      },
      onsubmit: async (event: SubmitEvent) => {
        event.preventDefault();
        const value = (id: string) => (form.querySelector(`#${id}`) as HTMLInputElement).value;
        if (!password.value) {
          error.hidden = false;
          password.setAttribute("aria-invalid", "true");
          password.setAttribute("aria-describedby", error.id);
          return password.focus();
        }
        submit.disabled = true;
        submit.setAttribute("aria-busy", "true");
        const ok = await ask<boolean>({
          kind: "popup:add",
          vault: vault?.id ?? "",
          title: value("new-name"),
          username: value("new-username"),
          password: password.value,
          url: value("new-url"),
        });
        submit.disabled = false;
        submit.removeAttribute("aria-busy");
        if (ok) return void show("list");
        urlError.hidden = false;
        website.setAttribute("aria-invalid", "true");
        paintHint();
        website.focus();
      },
    },
    h(
      "div",
      { class: "popup__scroll popup__scroll--padded stack stack--12" },
      field("new-name", "Name", host, { autofocus: true }),
      field("new-username", "Username or email", ""),
      h(
        "div",
        { class: "field" },
        h("label", { class: "field__label", for: "new-password", text: "Password" }),
        h("div", { class: "input-box" }, password, reveal, generate),
        error,
      ),
      h("div", { class: "field" }, h("label", { class: "field__label", for: "new-url", text: "Website" }), website, hint, urlError),
      response.vaults.length > 1 && picker,
    ),
    h("footer", { class: "popup__actions" }, h("button", { type: "button", class: "btn", text: "Cancel", onclick: leave }), submit),
  );
  paintHint();
  root.replaceChildren(h("header", { class: "popup__bar" }, backButton(leave), h("h1", { tabindex: -1, text: "New login" })), form);
}

function renderGenerator(): void {
  const options: GeneratorOptions = { ...DEFAULT_GENERATOR };
  const output = h("output", { id: "generated", class: "generator__value", "aria-label": "Generated password" });
  const meter = h("div", { class: "generator__meter", hidden: true });
  const reveal = h("button", {
    type: "button",
    class: "icon-btn",
    "aria-controls": "generated",
    "data-tip": "end",
    onclick: () => {
      shown = !shown;
      paint();
    },
  });
  const controls = h("div");
  let current = "";
  let shown = false;

  function paint(): void {
    setSecret(output, shown ? current : null, current.length);
    meter.hidden = !shown;
    reveal.setAttribute("aria-pressed", String(shown));
    reveal.setAttribute("aria-label", `${shown ? "Hide" : "Show"} generated password`);
    reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal", 20));
  }

  async function roll(): Promise<void> {
    const result = await ask<Generated>({ kind: "generate", options });
    current = result.value;
    paint();
    meter.replaceChildren(strength(result.bits));
    root.querySelector(".generator :focus-visible")?.scrollIntoView({ block: "nearest" });
  }

  const range = (text: string, key: "length" | "words", min: number, max: number) => {
    const id = `gen-${key}`;
    const value = h("span", { class: "tnum", text: String(options[key]) });
    return h(
      "div",
      { class: "generator__range" },
      h("label", { for: id, text }),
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
      value,
    );
  };
  const toggle = (text: string, key: "uppercase" | "digits" | "symbols" | "capitalize" | "includeDigit") => {
    const id = `gen-${key}`;
    return h(
      "div",
      { class: "option option--between" },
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
    { type: "button", class: "btn btn--primary btn--block" },
    icon("action.copy", 20),
    h("span", { class: "btn__label", text: "Copy password" }),
  );
  copyButton.addEventListener("click", async () => {
    await navigator.clipboard.writeText(current);
    confirmButton(copyButton, `Generated password copied${await copied()}`);
  });
  renderControls();
  void roll();
  root.replaceChildren(
    h(
      "header",
      { class: "popup__bar" },
      backButton(() => void show("list")),
      h("h1", { tabindex: -1, text: "Generator" }),
    ),
    h(
      "div",
      { class: "popup__scroll popup__scroll--padded" },
      h(
        "div",
        { class: "generator" },
        h(
          "div",
          { class: "generator__field" },
          output,
          reveal,
          iconButton("action.regenerate", "Generate another", { onclick: () => void roll() }),
        ),
        meter,
        kinds,
        controls,
      ),
    ),
    h("div", { class: "popup__fill" }, copyButton),
  );
}

async function render(): Promise<void> {
  const state = await ask<PopupState>({ kind: "popup:state" });
  if (!state.hasVault) S.view = "empty";
  else if (!state.unlocked) S.view = "locked";
  else if (S.view === "locked" || S.view === "empty") S.view = "list";
  if (state.open && S.view === "list") {
    const response = await ask<DetailResponse>({ kind: "popup:detail", ...state.open });
    S.detail = response.detail;
    S.host = response.host;
    S.scheme = response.scheme;
    S.port = response.port;
    S.view = "detail";
  }
  leaveForm = null;
  if (S.view === "empty") renderEmpty();
  else if (S.view === "locked") renderLocked(state);
  else if (S.view === "detail") renderDetail();
  else if (S.view === "generator") renderGenerator();
  else if (S.view === "new") await renderNew();
  else await renderList(state);
}

root.addEventListener("keydown", (event) => {
  if (event.key !== "Escape" || document.querySelector(":popover-open, dialog[open]")) return;
  if (S.view === "new" && leaveForm) {
    event.preventDefault();
    leaveForm();
  } else if (S.view === "detail" || S.view === "generator") void show("list");
});

document.addEventListener("keydown", (event) => {
  if (event.key !== "/" || event.ctrlKey || event.metaKey || event.altKey || document.querySelector(":popover-open, dialog[open]")) return;
  const search = root.querySelector<HTMLElement>("[role=searchbox]");
  if (!search || event.target === search) return;
  event.preventDefault();
  search.focus();
});

void show("list");
