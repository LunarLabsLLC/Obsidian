import { icons, marks } from "./icons.ts";

const SVG_NS = "http://www.w3.org/2000/svg";
const MASK = "•".repeat(12);

type Child = Node | string | null | undefined | false | Child[];
type Props = Record<string, unknown> | null;

export function h<K extends keyof HTMLElementTagNameMap>(tag: K, props?: Props, ...kids: Child[]): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props ?? {})) {
    if (value == null || value === false) continue;
    if (key === "class") el.className = String(value);
    else if (key === "text") el.textContent = String(value);
    else if (key === "dataset") Object.assign(el.dataset, value);
    else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2), value as EventListener);
    else if (key === "value" || key === "checked") Object.assign(el, { [key]: value });
    else el.setAttribute(key, value === true ? "" : String(value));
  }
  el.append(
    ...((kids as unknown[]).flat(Number.POSITIVE_INFINITY) as unknown[]).filter(
      (kid): kid is Node | string => kid != null && kid !== false,
    ),
  );
  return el;
}

function svg(tag: string, attrs: Record<string, string | number>): SVGElement {
  const el = document.createElementNS(SVG_NS, tag) as SVGElement;
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, String(value));
  return el;
}

export function icon(name: string, size = 16): SVGElement {
  const nodes = icons[name];
  if (!nodes) throw new Error(`unknown icon ${name}`);
  const el = svg("svg", {
    class: "icon",
    viewBox: "0 0 24 24",
    width: size,
    height: size,
    fill: "none",
    stroke: "currentColor",
    "stroke-width": size >= 24 ? 1.5 : size >= 20 ? 1.75 : 2,
    "stroke-linecap": "round",
    "stroke-linejoin": "round",
    "aria-hidden": "true",
  });
  el.style.width = el.style.height = `${size}px`;
  for (const [tag, attrs] of nodes) el.append(svg(tag, attrs));
  return el;
}

export function mark(size = 64): SVGElement {
  const cut = marks[size < 32 ? "micro" : "standard"];
  const el = svg("svg", { class: "mark", viewBox: cut.viewBox, width: size, height: size, "aria-hidden": "true" });
  el.append(svg("path", { d: cut.d, fill: "currentColor", "fill-rule": "evenodd" }));
  return el;
}

export function tile(text: string, size = 28): HTMLElement {
  return h("span", { class: `tile${size === 28 ? "" : ` tile--${size}`}`, "aria-hidden": "true" }, text.slice(0, 1).toUpperCase());
}

export function secretRuns(value: string): HTMLElement[] {
  const kind = (ch: string) => (/\d/.test(ch) ? "secret__digit" : /[A-Za-z\s]/.test(ch) ? "" : "secret__symbol");
  const runs: { kind: string; text: string }[] = [];
  for (const ch of value) {
    const last = runs[runs.length - 1];
    if (last && last.kind === kind(ch)) last.text += ch;
    else runs.push({ kind: kind(ch), text: ch });
  }
  return runs.map((run) => h("span", { class: run.kind || null, text: run.text }));
}

export function setSecret(el: HTMLElement, value: string | null): void {
  el.classList.add("secret");
  el.classList.toggle("secret--masked", value === null);
  el.replaceChildren(
    ...(value === null
      ? [h("span", { "aria-hidden": "true", text: MASK }), h("span", { class: "sr-only", text: "Hidden" })]
      : secretRuns(value)),
  );
}

export function announce(text: string): void {
  let region = document.getElementById("live");
  if (!region) {
    region = h("div", { id: "live", class: "sr-only", role: "status", "aria-live": "polite" });
    document.body.append(region);
  }
  const target = region;
  target.textContent = "";
  requestAnimationFrame(() => {
    target.textContent = text;
  });
}

export function flash(el: Element | null, text: string): void {
  if (!(el instanceof HTMLElement) || el.dataset.flash) return;
  const before = el.textContent;
  el.dataset.flash = "1";
  el.classList.add("row__sub--flash");
  el.textContent = text;
  announce(text);
  setTimeout(() => {
    delete el.dataset.flash;
    el.classList.remove("row__sub--flash");
    el.textContent = before;
  }, 1500);
}

export function confirmButton(button: HTMLButtonElement, done: string, glyph = "action.copy"): void {
  if (button.dataset.copied) return;
  const label = button.getAttribute("aria-label");
  const text = button.querySelector(".btn__label");
  const before = text?.textContent;
  const size = Number(button.querySelector("svg")?.getAttribute("width") ?? 16);
  button.dataset.copied = "1";
  button.querySelector("svg")?.replaceWith(icon("action.confirm", size));
  if (text) text.textContent = done;
  else button.setAttribute("aria-label", done);
  announce(done);
  setTimeout(() => {
    delete button.dataset.copied;
    button.querySelector("svg")?.replaceWith(icon(glyph, size));
    if (text) text.textContent = before ?? "";
    else if (label) button.setAttribute("aria-label", label);
  }, 1500);
}

export function strength(bits: number): HTMLElement {
  const score = bits < 45 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const [word, kind] = [
    ["Weak", "warning"],
    ["Fair", "warning"],
    ["Good", "success"],
    ["Strong", "success"],
  ][score - 1];
  return h(
    "span",
    { class: `strength status--${kind}` },
    h(
      "span",
      { class: "strength__bar", "aria-hidden": "true" },
      [1, 2, 3, 4].map((n) => h("i", { class: n <= score ? "is-on" : null })),
    ),
    h("span", { text: word }),
  );
}

export function roving(container: HTMLElement, selector: string): (active?: Element | null) => void {
  const items = () => [...container.querySelectorAll<HTMLElement>(selector)].filter((el) => el.offsetParent !== null);
  const sync = (active?: Element | null) => {
    items().forEach((el, i) => {
      el.tabIndex = (active ? el === active : i === 0) ? 0 : -1;
    });
  };
  container.addEventListener("keydown", (event) => {
    const list = items();
    const index = list.indexOf(document.activeElement as HTMLElement);
    if (index < 0) return;
    const next = ({ ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: list.length - 1 } as Record<string, number>)[event.key];
    if (next === undefined || next < 0 || next >= list.length) return;
    event.preventDefault();
    sync(list[next]);
    list[next].focus();
  });
  container.addEventListener("focusin", (event) => {
    if (event.target instanceof Element && event.target.matches(selector)) sync(event.target);
  });
  sync();
  return sync;
}

export interface MenuEntry {
  label: string;
  checked?: boolean;
  leading?: Node;
  hint?: string;
  onSelect: () => void;
}

export function menu(anchor: HTMLElement, entries: MenuEntry[], label: string, align: "start" | "end" = "start"): void {
  const el = h("div", { class: "menu", role: "menu", popover: "auto", "aria-label": label });
  const close = () => el.isConnected && el.hidePopover();
  for (const entry of entries) {
    el.append(
      h(
        "button",
        {
          type: "button",
          tabindex: -1,
          class: "menu__item",
          role: entry.checked === undefined ? "menuitem" : "menuitemradio",
          "aria-checked": entry.checked === undefined ? null : String(entry.checked),
          onclick: () => {
            close();
            entry.onSelect();
          },
        },
        entry.leading,
        h(
          "span",
          { class: "menu__text" },
          h("span", { class: "truncate", text: entry.label }),
          entry.hint && h("span", { class: "menu__hint", text: entry.hint }),
        ),
        entry.checked !== undefined && h("span", { class: "menu__check" }, icon("action.confirm")),
      ),
    );
  }
  const buttons = () => [...el.querySelectorAll<HTMLButtonElement>(".menu__item")];
  el.addEventListener("keydown", (event) => {
    const list = buttons();
    const index = list.indexOf(document.activeElement as HTMLButtonElement);
    const move = ({ ArrowDown: index + 1, ArrowUp: index - 1, Home: 0, End: list.length - 1 } as Record<string, number>)[event.key];
    if (move === undefined) return;
    event.preventDefault();
    list[(move + list.length) % list.length].focus();
  });
  el.addEventListener("toggle", (event) => {
    if ((event as ToggleEvent).newState !== "closed") return;
    const hadFocus = el.contains(document.activeElement);
    el.remove();
    anchor.setAttribute("aria-expanded", "false");
    if (hadFocus || document.activeElement === document.body) anchor.focus();
  });
  (document.querySelector("main") ?? document.body).append(el);
  el.showPopover();
  const rect = anchor.getBoundingClientRect();
  const pad = 8;
  const left = align === "end" ? rect.right - el.offsetWidth : rect.left;
  el.style.left = `${Math.max(pad, Math.min(left, innerWidth - el.offsetWidth - pad))}px`;
  el.style.top = `${Math.max(pad, Math.min(rect.bottom + 4, innerHeight - el.offsetHeight - pad))}px`;
  anchor.setAttribute("aria-expanded", "true");
  (buttons().find((button) => button.getAttribute("aria-checked") === "true") ?? buttons()[0])?.focus();
}

export function reportHeight(): void {
  if (parent === window) return;
  new ResizeObserver(() => parent.postMessage({ obsidianFrameHeight: document.body.offsetHeight }, "*")).observe(document.body);
}

const ARM_DELAY_MS = 400;

type VisibilityEntry = IntersectionObserverEntry & { isVisible?: boolean };

export const hasOcclusionDetection = (): boolean => "isVisible" in IntersectionObserverEntry.prototype;

const seenInViewport = (entry: IntersectionObserverEntry, occlusionDetection: boolean): boolean =>
  entry.isIntersecting && (!occlusionDetection || (entry as VisibilityEntry).isVisible === true);

export interface VisibilityGate {
  watch(targets: Element[]): void;
  armed(): boolean;
}

export function visibilityGate(onChange: (armed: boolean) => void): VisibilityGate {
  const occlusionDetection = hasOcclusionDetection();
  const seen = new Map<Element, boolean>();
  let visibleSince = 0;
  let armed = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const update = () => {
    clearTimeout(timer);
    const allSeen = seen.size > 0 && [...seen.values()].every(Boolean);
    if (!allSeen) visibleSince = 0;
    else if (visibleSince === 0) visibleSince = performance.now();
    const waiting = visibleSince === 0 ? ARM_DELAY_MS : visibleSince + ARM_DELAY_MS - performance.now();
    const next = allSeen && waiting <= 0;
    if (allSeen && !next) timer = setTimeout(update, waiting + 1);
    if (next === armed) return;
    armed = next;
    onChange(armed);
  };
  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) seen.set(entry.target, seenInViewport(entry, occlusionDetection));
      update();
    },
    { threshold: [1], trackVisibility: occlusionDetection, delay: 100 } as IntersectionObserverInit,
  );
  return {
    watch(targets) {
      observer.disconnect();
      seen.clear();
      for (const target of targets) {
        seen.set(target, false);
        observer.observe(target);
      }
      update();
    },
    armed: () => armed,
  };
}

export function dialog(title: string, body: Node, actions: Node[]): HTMLDialogElement {
  const id = `dialog-${Math.random().toString(36).slice(2)}`;
  const el = h(
    "dialog",
    { class: "dialog", "aria-labelledby": id },
    h(
      "div",
      { class: "dialog__head" },
      h("h2", { id, class: "t-title", text: title }),
      h(
        "button",
        { type: "button", class: "icon-btn", "aria-label": "Close", "data-tip": "end", onclick: () => el.close() },
        icon("action.close"),
      ),
    ),
    h("div", { class: "dialog__body" }, body),
    h("div", { class: "dialog__foot" }, actions),
  );
  el.addEventListener("close", () => el.remove());
  document.body.append(el);
  el.showModal();
  el.querySelector<HTMLElement>("[autofocus]")?.focus();
  return el;
}
