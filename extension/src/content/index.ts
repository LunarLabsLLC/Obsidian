import type { PageRequest, TabMessage } from "../shared/messages.ts";
import { marks } from "../shared/ui/icons.ts";
import { bestLoginFields, fieldsAround, isLoginField, type LoginFields, setValue, visible, wantsNewPassword } from "./forms.ts";

const SVG_NS = "http://www.w3.org/2000/svg";
const MENU_WIDTH = 320;
const STYLE = `
:host { all: initial !important; display: contents !important; }
button { position: fixed; z-index: 2147483647; display: grid; place-items: center; box-sizing: border-box; width: 28px; height: 28px; margin: 0; padding: 0; border: 1px solid #c9c4b8; border-radius: 6px; background: #0d0e10; color: #edece8; cursor: pointer; }
button:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; }
iframe { position: fixed; z-index: 2147483647; display: block; width: ${MENU_WIDTH}px; height: 0; margin: 0; padding: 0; border: 0; border-radius: 8px; box-shadow: 0 8px 24px rgb(0 0 0 / 0.5); color-scheme: normal; background: transparent; }
`;

declare global {
  interface Window {
    obsidianContent?: boolean;
  }
}

function send<T>(message: PageRequest): Promise<T | null> {
  return chrome.runtime.sendMessage(message).catch(() => null);
}

function host(tag: string): { element: HTMLElement; root: ShadowRoot } {
  const element = document.createElement(tag);
  const root = element.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = STYLE;
  root.append(style);
  return { element, root };
}

function micromark(): SVGElement {
  const el = document.createElementNS(SVG_NS, "svg");
  el.setAttribute("viewBox", marks.micro.viewBox);
  el.setAttribute("width", "16");
  el.setAttribute("height", "16");
  el.setAttribute("aria-hidden", "true");
  const path = document.createElementNS(SVG_NS, "path");
  path.setAttribute("d", marks.micro.d);
  path.setAttribute("fill", "currentColor");
  path.setAttribute("fill-rule", "evenodd");
  el.append(path);
  return el;
}

function frame(page: string, token: string, title: string): HTMLIFrameElement {
  const el = document.createElement("iframe");
  el.src = `${chrome.runtime.getURL(page)}#${token}`;
  el.title = title;
  el.setAttribute("allow", "");
  el.setAttribute("tabindex", "0");
  return el;
}

const TOP_LAYER = ":popover-open, dialog:modal";

function shadowOf(element: Element): ShadowRoot | null {
  if (!(element instanceof HTMLElement)) return null;
  const firefox = (element as HTMLElement & { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot;
  if (firefox !== undefined) return firefox;
  return chrome.dom?.openOrClosedShadowRoot?.(element) ?? element.shadowRoot;
}

function topLayerIn(root: Document | ShadowRoot): boolean {
  if (root.querySelector(TOP_LAYER)) return true;
  for (const element of root.querySelectorAll("*")) {
    const inner = shadowOf(element);
    if (inner && topLayerIn(inner)) return true;
  }
  return false;
}

function hiddenByPage(host: HTMLElement): boolean {
  if (document.fullscreenElement || host.parentNode !== document.documentElement) return true;
  for (let next = host.nextElementSibling; next; next = next.nextElementSibling) if (next !== prompt?.element) return true;
  const style = getComputedStyle(document.documentElement);
  const effects = [style.filter, style.clipPath, style.maskImage || "none"].some((value) => value !== "none");
  return Number(style.opacity) < 1 || effects || style.mixBlendMode !== "normal" || topLayerIn(document);
}

let menusAllowed = false;
let field: HTMLInputElement | null = null;
let marker: { element: HTMLElement; button: HTMLButtonElement; field: HTMLInputElement } | null = null;
let menu: {
  element: HTMLElement;
  iframe: HTMLIFrameElement;
  field: HTMLInputElement;
  token: string;
  watch: ReturnType<typeof setInterval>;
} | null = null;
let prompt: { element: HTMLElement; iframe: HTMLIFrameElement; token: string } | null = null;
const typed = new WeakMap<HTMLInputElement, string>();

function placeMarker(): void {
  if (!marker) return;
  const rect = marker.field.getBoundingClientRect();
  marker.button.style.top = `${rect.top + Math.max(0, (rect.height - 28) / 2)}px`;
  marker.button.style.left = `${rect.right - 34}px`;
}

function placeMenu(): void {
  if (!menu) return;
  const rect = menu.field.getBoundingClientRect();
  menu.iframe.style.top = `${rect.bottom + 4}px`;
  menu.iframe.style.left = `${Math.max(8, Math.min(rect.left, innerWidth - MENU_WIDTH - 8))}px`;
}

function closeMenu(refocus: boolean): void {
  if (!menu) return;
  const target = menu.field;
  clearInterval(menu.watch);
  menu.element.remove();
  menu = null;
  marker?.button.setAttribute("aria-expanded", "false");
  if (refocus) target.focus();
}

async function openMenu(target: HTMLInputElement): Promise<void> {
  closeMenu(false);
  const token = await send<string>({ kind: "page:menu", newPassword: wantsNewPassword(target) });
  if (!token || !target.isConnected) return;
  const { element, root } = host("obsidian-menu");
  const iframe = frame("inline-menu.html", token, "Obsidian autofill menu");
  root.append(iframe);
  document.documentElement.append(element);
  if (hiddenByPage(element)) {
    element.remove();
    return;
  }
  const watch = setInterval(() => {
    if (menu?.element === element && hiddenByPage(element)) closeMenu(false);
  }, 100);
  menu = { element, iframe, field: target, token, watch };
  marker?.button.setAttribute("aria-expanded", "true");
  placeMenu();
}

function hideMarker(): void {
  marker?.element.remove();
  marker = null;
}

function showMarker(target: HTMLInputElement): void {
  if (marker?.field === target) return;
  hideMarker();
  const { element, root } = host("obsidian-marker");
  const button = document.createElement("button");
  button.type = "button";
  button.setAttribute("aria-label", "Obsidian autofill");
  button.setAttribute("aria-expanded", "false");
  button.append(micromark());
  button.addEventListener("click", (event) => {
    if (!event.isTrusted) return;
    if (menu) closeMenu(true);
    else void openMenu(target);
  });
  root.append(button);
  target.after(element);
  marker = { element, button, field: target };
  placeMarker();
}

function onFocus(event: Event): void {
  if (!menusAllowed || !event.isTrusted) return;
  const target = event.target;
  if (!(target instanceof HTMLInputElement) || !isLoginField(target)) return;
  field = target;
  showMarker(target);
}

function onKeydown(event: KeyboardEvent): void {
  if (!event.isTrusted || event.target !== field || !field) return;
  if (event.key === "ArrowDown" && !event.altKey && !event.ctrlKey && !event.metaKey) {
    event.preventDefault();
    if (menu) menu.iframe.focus();
    else void openMenu(field);
  } else if (event.key === "Escape" && menu) {
    closeMenu(false);
  }
}

function fill(message: Extract<TabMessage, { kind: "fill" }>): boolean {
  if (location.origin !== message.origin) return false;
  if (message.fromMenu && (!menu || hiddenByPage(menu.element))) {
    closeMenu(false);
    return false;
  }
  const fields: LoginFields | null = message.fromMenu && menu ? fieldsAround(menu.field) : bestLoginFields();
  if (!fields) return false;
  let filled = false;
  if (message.username !== null && fields.username && visible(fields.username)) {
    setValue(fields.username, message.username);
    typed.set(fields.username, message.username);
    filled = true;
  }
  if (message.password !== null) {
    const targets = message.username === null ? fields.passwords : fields.passwords.slice(0, 1);
    for (const input of targets.filter(visible)) {
      setValue(input, message.password);
      typed.set(input, message.password);
      filled = true;
    }
  }
  closeMenu(true);
  return filled;
}

let lastSubmitted = "";

function capture(form: ParentNode | null): void {
  const scope = form ?? document;
  const password = [...scope.querySelectorAll("input")].find(
    (input) => input.type === "password" && input.value && typed.get(input) === input.value,
  );
  if (!password) return;
  const fields = fieldsAround(password);
  const username = fields.username?.value ?? "";
  const key = `${username}\n${password.value}`;
  if (key === lastSubmitted) return;
  lastSubmitted = key;
  void send({ kind: "page:submitted", username, password: password.value });
}

function showPrompt(token: string): void {
  if (window !== top || prompt?.token === token) return;
  prompt?.element.remove();
  const { element, root } = host("obsidian-prompt");
  const iframe = frame("save-prompt.html", token, "Obsidian save prompt");
  iframe.style.top = "12px";
  iframe.style.right = "12px";
  root.append(iframe);
  document.documentElement.append(element);
  prompt = { element, iframe, token };
}

function resize(token: string, height: number): void {
  const target = menu?.token === token ? menu.iframe : prompt?.token === token ? prompt.iframe : null;
  if (target) target.style.height = `${Math.min(Math.max(0, height), 600)}px`;
}

function closePrompt(): void {
  prompt?.element.remove();
  prompt = null;
}

function start(): void {
  if (window.obsidianContent) return;
  window.obsidianContent = true;
  chrome.runtime.onMessage.addListener((message: TabMessage, sender, reply) => {
    if (sender.id !== chrome.runtime.id || sender.tab) return;
    if (message.kind === "fill") reply(fill(message));
    else if (message.kind === "menu:close") closeMenu(message.refocus);
    else if (message.kind === "prompt:show") showPrompt(message.token);
    else if (message.kind === "prompt:close") closePrompt();
    else if (message.kind === "frame:height") resize(message.token, message.height);
  });
  document.addEventListener("focusin", onFocus, true);
  document.addEventListener("pointerdown", onFocus, true);
  document.addEventListener("keydown", onKeydown, true);
  document.addEventListener(
    "input",
    (event) => {
      if (event.isTrusted && event.target instanceof HTMLInputElement) typed.set(event.target, event.target.value);
    },
    true,
  );
  document.addEventListener(
    "submit",
    (event) => {
      if (event.isTrusted && event.target instanceof HTMLFormElement) capture(event.target);
    },
    true,
  );
  document.addEventListener(
    "click",
    (event) => {
      if (!event.isTrusted) return;
      const button = (event.target as Element | null)?.closest?.("button, input[type=submit], [role=button]");
      if (button) capture((button as HTMLButtonElement).form ?? null);
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (event) => {
      if (event.isTrusted && event.key === "Enter" && event.target instanceof HTMLInputElement) capture(event.target.form);
    },
    true,
  );
  const place = () => {
    placeMarker();
    placeMenu();
  };
  addEventListener("scroll", place, { capture: true, passive: true });
  addEventListener("resize", place, { passive: true });
  void send<{ menus: boolean; prompt: string | null }>({ kind: "page:hello" }).then((hello) => {
    menusAllowed = Boolean(hello?.menus);
    if (hello?.prompt) showPrompt(hello.prompt);
    const active = document.activeElement;
    if (menusAllowed && active instanceof HTMLInputElement && isLoginField(active)) field = active;
  });
}

start();
