import { COVERED, type FrameRequest, type PromptView } from "../shared/messages.ts";
import { DIFFERENT_FROM_EACH_LOGIN, PASSWORD_USED_ON } from "../shared/notice.ts";
import { announce, h, icon, mark, menu, setSecret, tile } from "../shared/ui/ui.ts";
import { choiceMissing } from "./update-choice.ts";

const token = location.hash.slice(1);
const root = document.getElementById("prompt") as HTMLElement;
const TITLES = {
  save: "Save this login?",
  update: "Update saved password?",
  known: "Already saved",
  saved: "Saved",
  updated: "Saved",
  never: "Not asking on this site",
  locked: "Unlock to save this login",
  expired: "Login not saved",
};

function ask<T>(request: FrameRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

const REFUSED =
  "Obsidian ignored that press because this page could hide or alter this prompt. Nothing was changed. Try again, or use the Obsidian button in your browser toolbar.";

async function act(request: FrameRequest): Promise<void> {
  const reply = await ask<unknown>(request);
  const refused = root.querySelector("#refused");
  if (reply !== COVERED) {
    refused?.remove();
    return;
  }
  const body = root.querySelector<HTMLElement>(".inpage__body");
  if (!body) return;
  const alert =
    refused ?? h("div", { class: "banner status--warning", id: "refused", role: "alert", "aria-atomic": "true" }, icon("status.warning"));
  const message = h("span", { "aria-hidden": "true", text: REFUSED });
  alert.querySelector("span")?.remove();
  alert.append(message);
  if (!refused) body.append(alert);
  requestAnimationFrame(() => {
    requestAnimationFrame(() => message.replaceWith(h("span", { text: REFUSED })));
  });
}

const dismiss = () => ask({ kind: "prompt:dismiss", token });
const openPopup = () => ask({ kind: "frame:open-popup", token });
let savedTitle = "";
let savedUsername = "";
let viewTimer: ReturnType<typeof setInterval> | undefined;
let shown: PromptView["state"] | undefined;
let unlockedWhileAway = false;
let latest: PromptView | undefined;
let closing = false;

function secretRow(text: string, value: string): HTMLElement {
  const id = `secret-${text.replace(/\W+/g, "-").toLowerCase()}`;
  const span = h("span", { id });
  setSecret(span, null);
  const reveal = h(
    "button",
    {
      type: "button",
      class: "icon-btn",
      "aria-label": "Show password",
      "aria-pressed": "false",
      "aria-controls": id,
      "data-tip": "top-end",
    },
    icon("action.reveal"),
  );
  reveal.addEventListener("click", () => {
    const shown = reveal.getAttribute("aria-pressed") !== "true";
    setSecret(span, shown ? value : null);
    reveal.setAttribute("aria-pressed", String(shown));
    reveal.setAttribute("aria-label", `${shown ? "Hide" : "Show"} password`);
    reveal.replaceChildren(icon(shown ? "action.conceal" : "action.reveal"));
  });
  return h(
    "div",
    { class: "field-row" },
    h("dt", { class: "field-row__label", text }),
    h("dd", { class: "field-row__value" }, span),
    h("dd", { class: "field-row__actions" }, reveal),
  );
}

const plainRow = (text: string, value: string) =>
  h("div", { class: "field-row" }, h("dt", { class: "field-row__label", text }), h("dd", { class: "field-row__value ident", text: value }));

const loginRow = (title: string, username: string | null, host: string) =>
  h(
    "div",
    { class: "row row--two" },
    tile(title, host),
    h(
      "span",
      { class: "row__body" },
      h("span", { class: "row__title", text: title }),
      h("span", { class: "row__sub ident", text: username ?? "" }),
    ),
  );

const actions = (primary: HTMLElement | null, secondary = "Not now") =>
  h("div", { class: "inpage__actions" }, h("button", { type: "button", class: "btn", text: secondary, onclick: dismiss }), primary);

function saveBody(view: PromptView): HTMLElement {
  let vault = view.vaults[0];
  const name = h("input", { class: "input", id: "name", type: "text", value: view.title, autocomplete: "off" });
  const username = h("input", {
    class: "input ident",
    id: "username",
    type: "text",
    value: view.username,
    autocomplete: "off",
    autocapitalize: "off",
    spellcheck: "false",
    "aria-describedby": view.username ? null : "username-hint",
  });
  const picker = h("button", { type: "button", class: "btn btn--start", id: "vault", "aria-haspopup": "menu", "aria-expanded": "false" });
  const paint = () =>
    picker.replaceChildren(h("span", { class: "grow", text: `Save to ${vault?.name ?? ""}` }), icon("chevron.updown", 14));
  paint();
  picker.addEventListener("click", () =>
    menu(
      picker,
      view.vaults.map((entry) => ({
        label: entry.name,
        checked: entry === vault,
        onSelect: () => {
          vault = entry;
          paint();
        },
      })),
      "Save to vault",
    ),
  );
  return h(
    "form",
    {
      class: "inpage__state",
      novalidate: true,
      onsubmit: async (event: SubmitEvent) => {
        event.preventDefault();
        savedTitle = name.value.trim() || view.host;
        savedUsername = username.value;
        await act({ kind: "prompt:save", token, title: savedTitle, username: username.value, vault: vault?.id ?? "" });
      },
    },
    h(
      "div",
      { class: "inpage__body" },
      h("div", { class: "field" }, h("label", { class: "field__label", for: "name", text: "Name" }), name),
      h(
        "div",
        { class: "field" },
        h("label", { class: "field__label", for: "username", text: "Username or email" }),
        username,
        !view.username &&
          h("p", {
            class: "field__hint t-label",
            id: "username-hint",
            text: "Obsidian only reads a username you type or paste on the page. Add it here to save it.",
          }),
      ),
      h("dl", { class: "fields" }, secretRow("Password", view.password), plainRow("Website", view.host)),
      view.vaults.length > 1 && picker,
    ),
    actions(h("button", { type: "submit", class: "btn btn--primary" }, icon("action.confirm", 18), "Save")),
  );
}

const CHOOSE = "Choose the login to update";

function updateBody(view: PromptView): HTMLElement {
  let choice: number | null = null;
  const submit = h(
    "button",
    {
      type: "submit",
      class: "btn btn--primary",
      "aria-disabled": view.choices.length > 0 ? "true" : null,
      "aria-describedby": view.choices.length > 0 ? "choice" : null,
    },
    icon("action.confirm", 18),
    "Update",
  );
  const picker =
    view.choices.length > 0 &&
    h(
      "fieldset",
      { class: "stack stack--4" },
      h("legend", { class: "field__label", id: "choice", text: CHOOSE }),
      view.choices.map((login, index) =>
        h(
          "label",
          { class: "option" },
          h("input", {
            class: "radio",
            type: "radio",
            name: "choice",
            onchange: () => {
              choice = index;
              submit.removeAttribute("aria-disabled");
              submit.removeAttribute("aria-describedby");
            },
          }),
          h(
            "span",
            { class: "stack stack--2" },
            h("span", { text: login.title }),
            h("span", { class: "t-label c-secondary ident", text: login.username ?? "" }),
          ),
        ),
      ),
    );
  return h(
    "form",
    {
      class: "inpage__state",
      novalidate: true,
      onsubmit: async (event: SubmitEvent) => {
        event.preventDefault();
        if (choiceMissing(view.choices.length, choice)) {
          const first = root.querySelector<HTMLInputElement>("input[type=radio]");
          if (first) {
            if (document.activeElement === first) announce(CHOOSE);
            first.setAttribute("data-asked", "");
            first.addEventListener("blur", () => first.removeAttribute("data-asked"), { once: true });
            first.focus();
          }
          return;
        }
        await act({ kind: "prompt:update", token, choice });
      },
    },
    h(
      "div",
      { class: "inpage__body" },
      h(
        "p",
        null,
        PASSWORD_USED_ON,
        h("strong", { class: "ident", text: view.host }),
        view.choices.length ? DIFFERENT_FROM_EACH_LOGIN : " is different from the saved one.",
      ),
      picker,
      view.item && loginRow(view.item.title, view.item.username, view.host),
      h(
        "p",
        { class: "t-label" },
        h("button", {
          type: "button",
          class: "link-btn",
          text: "Save as a new login instead",
          onclick: (event: MouseEvent) => {
            if (event.isTrusted) void act({ kind: "prompt:as-new", token });
          },
        }),
      ),
      h("dl", { class: "fields" }, secretRow("New password", view.password)),
      h("p", { class: "c-secondary t-label", text: "The current password moves to this item's history." }),
    ),
    actions(submit),
  );
}

function savedBody(view: PromptView): HTMLElement {
  viewTimer = setInterval(() => {
    if (!document.hidden && document.hasFocus() && root.querySelector("button:focus")) reportActive();
  }, 4000);
  const stored = view.state === "updated" ? view.item : savedTitle ? { title: savedTitle, username: savedUsername } : null;
  const text =
    view.state === "updated"
      ? ["Password updated in ", h("strong", { text: view.item?.title ?? view.host }), "."]
      : [h("strong", { text: savedTitle || view.host }), view.savedTo ? ` saved to ${view.savedTo}.` : " saved."];
  return h(
    "div",
    { class: "inpage__state" },
    h(
      "div",
      { class: "inpage__body" },
      h("p", { role: "status" }, text),
      stored && loginRow(stored.title, stored.username, view.host),
      view.canOpen &&
        h(
          "p",
          null,
          h("button", { type: "button", class: "link-btn", text: "Open item", onclick: () => act({ kind: "prompt:open", token }) }),
        ),
      h("p", {
        class: "c-secondary t-label",
        text: "You can also undo for up to 5 minutes after saving. Open Obsidian from the toolbar in this tab.",
      }),
    ),
    h(
      "div",
      { class: "inpage__actions" },
      h("button", { type: "button", class: "btn", text: "Undo", onclick: () => act({ kind: "prompt:undo", token }) }),
      h("button", { type: "button", class: "btn", text: "Close", onclick: dismiss }),
    ),
  );
}

function knownBody(view: PromptView): HTMLElement {
  return h(
    "div",
    { class: "inpage__state" },
    h(
      "div",
      { class: "inpage__body", role: "status" },
      h("p", null, h("strong", { text: view.item?.title ?? view.host }), " is already saved with this password. Nothing was changed."),
      view.item && loginRow(view.item.title, view.item.username, view.host),
    ),
    actions(null, "Close"),
  );
}

function neverBody(view: PromptView): HTMLElement {
  return h(
    "div",
    { class: "inpage__state" },
    h(
      "div",
      { class: "inpage__body", role: "status" },
      h(
        "p",
        null,
        "Obsidian will not offer to save or update logins on ",
        h("strong", { class: "ident", text: view.site }),
        ". Filling saved logins there still works.",
      ),
      h("p", {
        class: "c-secondary t-label",
        text: "The login you just used was not saved. To be asked again later, open Settings and look under Saving logins.",
      }),
    ),
    h(
      "div",
      { class: "inpage__actions" },
      h("button", { type: "button", class: "btn", text: "Undo", onclick: () => act({ kind: "prompt:ask-again", token }) }),
      h("button", { type: "button", class: "btn", text: "Close", onclick: dismiss }),
    ),
  );
}

function headerTip(button: HTMLButtonElement): HTMLElement {
  const tip = h("span", { "data-tip": "end", "data-label": button.ariaLabel }, button);
  const reset = () => {
    if (!tip.matches(":hover") && !button.matches(":focus-visible")) delete tip.dataset.dismissed;
  };
  tip.addEventListener("pointerleave", reset);
  button.addEventListener("blur", reset);
  return tip;
}

function moreButton(view: PromptView): HTMLElement {
  const button = h(
    "button",
    {
      type: "button",
      class: "icon-btn icon-btn--sm",
      "aria-label": "More options",
      "aria-haspopup": "menu",
      "aria-expanded": "false",
    },
    icon("action.more", 14),
  );
  button.addEventListener("click", () =>
    menu(
      button,
      [
        {
          label: `Never ask on ${view.site}`,
          hint: "Stops save and update prompts on this site",
          leading: icon("action.mute"),
          onSelect: () => void act({ kind: "prompt:never", token }),
        },
        { label: "Saving settings", leading: icon("nav.settings"), onSelect: () => void ask({ kind: "prompt:settings", token }) },
      ],
      "Prompt options",
      "end",
    ),
  );
  return headerTip(button);
}

function lockedBody(view: PromptView): HTMLElement {
  const timer = h("span", { class: "tnum", role: "timer" });
  let left = view.secondsLeft;
  const tick = () => {
    timer.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
    left = Math.max(0, left - 1);
  };
  tick();
  clearInterval(viewTimer);
  viewTimer = setInterval(tick, 1000);
  return h(
    "div",
    { class: "inpage__state" },
    h(
      "div",
      { class: "inpage__body" },
      h(
        "p",
        null,
        "Obsidian is locked. Unlock it to check the login you just used on ",
        h("strong", { class: "ident", text: view.host }),
        ". Nothing is saved until you confirm here.",
      ),
      h(
        "p",
        { class: "c-secondary t-label" },
        "Until you unlock, the login is held in memory only, for ",
        timer,
        " more. It is dropped if you close the popup. Unlocking happens in the toolbar popup, never inside a page you are visiting.",
      ),
    ),
    actions(h("button", { type: "button", class: "btn btn--primary", onclick: openPopup }, icon("action.unlock"), "Unlock to save")),
  );
}

function expiredBody(view: PromptView): HTMLElement {
  return h(
    "div",
    { class: "inpage__state" },
    h(
      "div",
      { class: "inpage__body", role: "status" },
      h(
        "p",
        null,
        "The login you used on ",
        h("strong", { class: "ident", text: view.host }),
        " was not saved. Obsidian held it in memory for 5 minutes while locked and has dropped it.",
      ),
      h("p", { class: "c-secondary t-label", text: "Sign in to the site again while Obsidian is unlocked to get this prompt back." }),
    ),
    actions(null, "Close"),
  );
}

function lost(): PromptView | null {
  return latest ? { ...latest, state: "expired", username: "", password: "" } : null;
}

async function render(): Promise<void> {
  const view = (await ask<PromptView | null>({ kind: "prompt:init", token })) ?? lost();
  if (!view) return;
  clearInterval(viewTimer);
  const body = {
    save: saveBody,
    update: updateBody,
    known: knownBody,
    saved: savedBody,
    updated: savedBody,
    never: neverBody,
    locked: lockedBody,
    expired: expiredBody,
  }[view.state](view);
  root.replaceChildren(
    h(
      "header",
      { class: "inpage__head" },
      mark(16),
      h(
        "div",
        { class: "inpage__title" },
        h("h1", { id: "title", tabindex: -1 }, h("span", { text: TITLES[view.state] })),
        h("span", { class: "inpage__refusal", "aria-hidden": "true", text: "Press ignored. Try again." }),
      ),
      (view.state === "save" || view.state === "update") && moreButton(view),
      headerTip(
        h(
          "button",
          { type: "button", class: "icon-btn icon-btn--sm", "aria-label": "Dismiss", onclick: dismiss },
          icon("action.close", 14),
        ),
      ),
    ),
    body,
  );
  root.setAttribute("aria-labelledby", "title");
  if (shown && shown !== view.state) {
    if (shown !== "locked" || document.hasFocus()) root.querySelector<HTMLElement>("#title")?.focus();
    else unlockedWhileAway = true;
  }
  shown = view.state;
  latest = view;
}

const port = chrome.runtime.connect({ name: `prompt:${token}` });
port.onMessage.addListener((message: { kind: string }) => {
  if (message.kind === "close") {
    closing = true;
    clearInterval(viewTimer);
  }
  if (message.kind === "refresh") void render();
});
port.onDisconnect.addListener(() => {
  if (closing) return;
  clearInterval(viewTimer);
  void render();
});
let reported = 0;
function reportActive(): void {
  if (shown !== "saved" && shown !== "updated") return;
  const now = Date.now();
  if (now - reported < 1000) return;
  reported = now;
  void ask({ kind: "prompt:active", token });
}
for (const kind of ["pointerdown", "pointermove", "keydown"]) {
  window.addEventListener(kind, (event) => event.isTrusted && reportActive(), true);
}
for (const kind of ["focusin", "focusout"]) {
  root.addEventListener(kind, (event) => {
    if (event.isTrusted && event.target instanceof HTMLButtonElement) reportActive();
  });
}
window.addEventListener("keydown", (event) => {
  if (event.key !== "Escape" || event.repeat || document.querySelector(":popover-open")) return;
  for (const tip of root.querySelectorAll<HTMLElement>(".inpage__head [data-tip]")) {
    if (tip.hasAttribute("data-dismissed") || !tip.matches(":hover, :has(:focus-visible)")) continue;
    const style = getComputedStyle(tip, "::after");
    if (style.display === "none" || style.visibility !== "visible") continue;
    tip.dataset.dismissed = "";
    return;
  }
  void dismiss();
});
window.addEventListener("focus", () => {
  if (!unlockedWhileAway) return;
  unlockedWhileAway = false;
  setTimeout(() => {
    if (document.activeElement === document.body) root.querySelector<HTMLElement>("#title")?.focus();
  });
});
void render();
