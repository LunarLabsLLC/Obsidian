import type { FrameRequest, PromptView } from "../shared/messages.ts";
import { h, icon, mark, menu, reportHeight, setSecret, tile, visibilityGate } from "../shared/ui/ui.ts";

const token = location.hash.slice(1);
const root = document.getElementById("prompt") as HTMLElement;
const TITLES = {
  save: "Save this login?",
  update: "Update saved password?",
  saved: "Saved",
  updated: "Saved",
  never: "Not asking on this site",
  locked: "Unlock to save this login",
  expired: "Login not saved",
};

function ask<T>(request: FrameRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

const dismiss = () => ask({ kind: "prompt:dismiss", token });
const openPopup = () => ask({ kind: "frame:open-popup" });
let savedTitle = "";
let countdown: ReturnType<typeof setInterval> | undefined;
let shown: PromptView["state"] | undefined;

const submitButtons = () => [...root.querySelectorAll<HTMLButtonElement>("form button[type=submit]")];
const gate = visibilityGate((isArmed) => {
  for (const button of submitButtons()) button.disabled = !isArmed;
});
const armed = gate.armed;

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

const actions = (primary: HTMLElement | null, secondary = "Not now") =>
  h("div", { class: "inpage__actions" }, h("button", { type: "button", class: "btn", text: secondary, onclick: dismiss }), primary);

function saveBody(view: PromptView): HTMLElement {
  let vault = view.vaults[0];
  const name = h("input", { class: "input", id: "name", type: "text", value: view.title, autocomplete: "off" });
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
      class: "inpage__body",
      novalidate: true,
      onsubmit: async (event: SubmitEvent) => {
        event.preventDefault();
        if (!armed()) return;
        savedTitle = name.value.trim() || view.host;
        await ask({ kind: "prompt:save", token, title: savedTitle, vault: vault?.id ?? "" });
      },
    },
    h("div", { class: "field" }, h("label", { class: "field__label", for: "name", text: "Name" }), name),
    h(
      "dl",
      { class: "fields" },
      view.username && plainRow("Username", view.username),
      secretRow("Password", view.password),
      plainRow("Website", view.host),
    ),
    view.vaults.length > 1 && picker,
    actions(h("button", { type: "submit", class: "btn btn--primary", text: "Save" })),
  );
}

function updateBody(view: PromptView): HTMLElement {
  return h(
    "form",
    {
      class: "inpage__body",
      novalidate: true,
      onsubmit: async (event: SubmitEvent) => {
        event.preventDefault();
        if (!armed()) return;
        await ask({ kind: "prompt:update", token });
      },
    },
    h("p", null, "The password you just used on ", h("strong", { class: "ident", text: view.host }), " is different from the saved one."),
    view.item &&
      h(
        "div",
        { class: "row row--two" },
        tile(view.item.title),
        h(
          "span",
          { class: "row__body" },
          h("span", { class: "row__title", text: view.item.title }),
          h("span", { class: "row__sub ident", text: view.item.username ?? "" }),
        ),
      ),
    h("dl", { class: "fields" }, secretRow("New password", view.password)),
    h("p", { class: "c-secondary t-label", text: "The current password moves to this item's history." }),
    actions(h("button", { type: "submit", class: "btn btn--primary", text: "Update" })),
  );
}

function savedBody(view: PromptView): HTMLElement {
  const text =
    view.state === "updated"
      ? ["Password updated in ", h("strong", { text: view.item?.title ?? view.host }), "."]
      : [h("strong", { text: savedTitle || view.host }), view.savedTo ? ` saved to ${view.savedTo}.` : " saved."];
  return h(
    "div",
    { class: "inpage__body", role: "status" },
    h("p", null, text),
    h(
      "div",
      { class: "inpage__actions" },
      h("button", { type: "button", class: "btn", text: "Undo", onclick: () => ask({ kind: "prompt:undo", token }) }),
      view.canOpen && h("button", { type: "button", class: "btn", text: "Open item", onclick: () => ask({ kind: "prompt:open", token }) }),
    ),
  );
}

function neverBody(view: PromptView): HTMLElement {
  return h(
    "div",
    { class: "inpage__body", role: "status" },
    h(
      "p",
      null,
      "Obsidian will not offer to save or update logins on ",
      h("strong", { class: "ident", text: view.site }),
      ". Filling saved logins there still works.",
    ),
    h(
      "div",
      { class: "inpage__actions" },
      h("button", { type: "button", class: "btn", text: "Undo", onclick: () => ask({ kind: "prompt:ask-again", token }) }),
      h("button", { type: "button", class: "btn", text: "Close", onclick: dismiss }),
    ),
    h("p", {
      class: "c-secondary t-label",
      text: "The login you just used was not saved. To be asked again later, open Settings and look under Saving logins.",
    }),
  );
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
      "data-tip": "start",
    },
    icon("action.more", 14),
  );
  button.addEventListener("click", () => {
    if (!armed()) return;
    menu(
      button,
      [
        {
          label: `Never ask on ${view.site}`,
          hint: "Stops save and update prompts on this site",
          leading: icon("action.mute"),
          onSelect: () => void ask({ kind: "prompt:never", token }),
        },
        { label: "Saving settings", leading: icon("nav.settings"), onSelect: () => void ask({ kind: "prompt:settings" }) },
      ],
      "Prompt options",
      "end",
    );
  });
  return button;
}

function lockedBody(view: PromptView): HTMLElement {
  const timer = h("span", { class: "tnum", role: "timer" });
  let left = view.secondsLeft;
  const tick = () => {
    timer.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
    left = Math.max(0, left - 1);
  };
  tick();
  clearInterval(countdown);
  countdown = setInterval(tick, 1000);
  return h(
    "div",
    { class: "inpage__body" },
    h(
      "p",
      null,
      "Obsidian is locked. Unlock it to save the login you just used on ",
      h("strong", { class: "ident", text: view.host }),
      ".",
    ),
    actions(h("button", { type: "button", class: "btn btn--primary", onclick: openPopup }, icon("action.unlock"), "Unlock to save")),
    h(
      "p",
      { class: "c-secondary t-label" },
      "Until you unlock, the login is held in memory only, for ",
      timer,
      " more. It is dropped if you close the popup. Unlocking happens in the toolbar popup, never inside a page you are visiting.",
    ),
  );
}

function expiredBody(view: PromptView): HTMLElement {
  return h(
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
    actions(null, "Close"),
  );
}

async function render(): Promise<void> {
  const view = await ask<PromptView | null>({ kind: "prompt:init", token });
  if (!view) return;
  clearInterval(countdown);
  const body = {
    save: saveBody,
    update: updateBody,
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
      h("h1", { id: "title", tabindex: -1, text: TITLES[view.state] }),
      (view.state === "save" || view.state === "update") && moreButton(view),
      h(
        "button",
        { type: "button", class: "icon-btn icon-btn--sm", "aria-label": "Dismiss", "data-tip": "start", onclick: dismiss },
        icon("action.close", 14),
      ),
    ),
    body,
  );
  for (const button of submitButtons()) button.disabled = !armed();
  gate.watch([...submitButtons(), ...root.querySelectorAll("[aria-label='More options']")]);
  root.setAttribute("aria-labelledby", "title");
  if (shown && shown !== view.state) root.querySelector<HTMLElement>("#title")?.focus();
  shown = view.state;
}

const port = chrome.runtime.connect({ name: `prompt:${token}` });
port.onMessage.addListener((message: { kind: string }) => {
  if (message.kind === "refresh") void render();
});
window.addEventListener("keydown", (event) => {
  if (event.key === "Escape" && !document.querySelector(":popover-open")) void dismiss();
});
reportHeight();
void render();
