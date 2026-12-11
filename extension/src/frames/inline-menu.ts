import type { FrameRequest, Generated, MenuView } from "../shared/messages.ts";
import { DEFAULT_GENERATOR } from "../shared/messages.ts";
import { SETTLE_MS, SHOWN_FRACTION, SHOWN_THRESHOLDS, shownFraction } from "../shared/settle.ts";
import { h, icon, mark, reportHeight, roving, setSecret, tile } from "../shared/ui/ui.ts";

const token = location.hash.slice(1);
const root = document.getElementById("menu") as HTMLElement;

function ask<T>(request: FrameRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

let shownAt = 0;

let firstPick: string | null = null;
let recheck: ReturnType<typeof setTimeout> | undefined;

const settled = () => shownAt > 0 && performance.now() - shownAt >= SETTLE_MS;

function sync(): void {
  if (!firstPick) return;
  const ready = settled();
  root.toggleAttribute("data-settling", !ready);
  clearTimeout(recheck);
  if (!ready && shownAt) recheck = setTimeout(sync, SETTLE_MS - (performance.now() - shownAt) + 1);
  if (ready && (document.activeElement === root || document.activeElement === document.body))
    root.querySelector<HTMLElement>(firstPick)?.focus({ preventScroll: true });
}

new IntersectionObserver(
  ([entry]) => {
    const seen =
      shownFraction(entry.boundingClientRect, entry.intersectionRect, innerWidth, innerHeight) >= SHOWN_FRACTION &&
      (entry as IntersectionObserverEntry & { isVisible?: boolean }).isVisible !== false;
    shownAt = seen ? shownAt || performance.now() : 0;
    sync();
  },
  { threshold: SHOWN_THRESHOLDS, trackVisibility: true, delay: 100 } as IntersectionObserverInit,
).observe(document.body);
chrome.runtime.connect({ name: `menu:${token}` }).onMessage.addListener((message: { kind?: unknown }) => {
  if (message?.kind !== "moved" || !shownAt) return;
  shownAt = performance.now();
  sync();
});
const close = (refocus: boolean) => ask({ kind: "menu:close", token, refocus });
const openPopup = () => ask({ kind: "frame:open-popup" });

function footer(host: string): HTMLElement {
  return h(
    "footer",
    { class: "inpage__foot" },
    mark(16),
    h("span", { class: "grow truncate" }, "Obsidian · ", h("span", { class: "ident", text: host })),
    h(
      "button",
      { type: "button", class: "icon-btn icon-btn--sm", "aria-label": "Open Obsidian", "data-tip": "top-end", onclick: openPopup },
      icon("action.open-app", 14),
    ),
  );
}

async function newPassword(): Promise<HTMLElement> {
  const output = h("output", { class: "secret", "aria-label": "Generated password" });
  let value = "";
  const roll = async () => {
    value = (await ask<Generated>({ kind: "generate", options: DEFAULT_GENERATOR })).value;
    setSecret(output, value);
  };
  await roll();
  return h(
    "div",
    { class: "inpage__body" },
    h(
      "div",
      { class: "well" },
      output,
      h(
        "button",
        { type: "button", class: "icon-btn icon-btn--sm", "aria-label": "Generate another", "data-tip": "end", onclick: roll },
        icon("action.regenerate", 14),
      ),
    ),
    h(
      "button",
      {
        type: "button",
        class: "btn btn--primary btn--block",
        onclick: () => settled() && ask({ kind: "menu:use", token, password: value }),
      },
      icon("action.fill"),
      h("span", { class: "btn__label", text: "Use this password" }),
    ),
    h("p", { class: "c-secondary t-label", text: "20 random characters. Obsidian offers to save it when you submit this form." }),
  );
}

async function render(): Promise<void> {
  const view = await ask<MenuView | null>({ kind: "menu:init", token });
  if (!view) return;
  let body: HTMLElement;
  if (view.state === "matches") {
    body = h(
      "ul",
      { class: "inpage__list", "aria-label": `Saved logins for ${view.host}` },
      view.items.map((item) =>
        h(
          "li",
          null,
          h(
            "button",
            {
              type: "button",
              class: "row row--two",
              "aria-label": `Fill ${item.title}, ${item.username ?? ""}`,
              onclick: () => settled() && ask({ kind: "menu:pick", token, id: item.id }),
            },
            tile(item.title),
            h(
              "span",
              { class: "row__body" },
              h("span", { class: "row__title", text: item.title }),
              h("span", { class: "row__sub ident", text: item.username ?? "" }),
            ),
          ),
        ),
      ),
    );
    roving(body, ".row");
  } else if (view.state === "locked") {
    body = h(
      "div",
      { class: "inpage__body" },
      h("p", null, h("strong", { text: "Obsidian is locked." }), " Unlock it to fill this form."),
      h(
        "button",
        { type: "button", class: "btn btn--primary btn--block", onclick: openPopup },
        icon("action.unlock"),
        "Unlock in the toolbar",
      ),
      h("p", {
        class: "c-secondary t-label",
        text: "This opens the Obsidian popup in your browser toolbar. The extension never asks for your master password inside a page you are visiting.",
      }),
    );
  } else if (view.state === "none") {
    body = h(
      "div",
      { class: "inpage__body" },
      h("p", null, "No saved login for ", h("strong", { class: "ident", text: view.host }), "."),
      h(
        "div",
        { class: "inpage__actions" },
        h("button", { type: "button", class: "btn", onclick: openPopup }, icon("action.search"), "Search vault"),
      ),
    );
  } else {
    body = await newPassword();
  }
  root.replaceChildren(h("h1", { id: "menu-title", class: "sr-only", text: `Obsidian for ${view.host}` }), body, footer(view.host));
  if (view.state === "matches" || view.state === "new-password") {
    firstPick = view.state === "matches" ? ".row" : ".btn--primary";
    root.tabIndex = -1;
    root.setAttribute("aria-labelledby", "menu-title");
    root.focus({ preventScroll: true });
    sync();
  } else {
    root.querySelector<HTMLElement>(":is(button, input)")?.focus({ preventScroll: true });
  }
}

window.addEventListener("keydown", (event) => {
  if (event.key !== "Escape") return;
  event.preventDefault();
  void close(true);
});
reportHeight(token);
void render();
