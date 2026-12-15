import type { PageRequest, TabMessage } from "../shared/messages.ts";
import { insideViewport, menuTop, SETTLE_WATCH_MS, Settle } from "../shared/settle.ts";
import { marks } from "../shared/ui/icons.ts";
import { concealedStyle } from "./concealment.ts";
import { bestLoginFields, fieldsAround, isLoginField, type LoginFields, setValue, visible, wantsNewPassword } from "./forms.ts";

const SVG_NS = "http://www.w3.org/2000/svg";
const MENU_WIDTH = 320;
const MARKER = 28;
const MARKER_INSET = 6;
const PROMPT_HEIGHT = 400;
const PROMPT_INSET = 12;
const REFUSED =
  "Obsidian is not showing its menu because this page could hide or alter it. To fill, use the Obsidian button in your browser toolbar.";
const STYLE = `
:host { all: initial !important; display: contents !important; }
button { position: fixed; top: 0; left: 0; z-index: 2147483647; display: grid; place-items: center; box-sizing: border-box; width: ${MARKER}px; height: ${MARKER}px; margin: 0; padding: 0; border: 1px solid #c9c4b8; border-radius: 6px; background: #0d0e10; color: #edece8; cursor: pointer; }
button:focus-visible { outline: 2px solid #1d4ed8; outline-offset: 2px; }
p { position: fixed; top: 0; left: 0; z-index: 2147483647; box-sizing: border-box; max-width: 320px; margin: 0; padding: 8px 12px; border: 1px solid #c9c4b8; border-radius: 6px; background: #0d0e10; color: #edece8; font: 500 12px/16px system-ui, sans-serif; text-align: start; pointer-events: none; }
:host(:popover-open) { all: initial !important; display: block !important; position: fixed !important; top: 0 !important; left: 0 !important; width: 0 !important; height: 0 !important; margin: 0 !important; padding: 0 !important; border: 0 !important; overflow: visible !important; background: transparent !important; }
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

const DOCUMENT_TOKEN = [...crypto.getRandomValues(new Uint8Array(16))].map((byte) => byte.toString(16).padStart(2, "0")).join("");

function sameOriginChain(): boolean {
  try {
    for (let frame: Window = self; frame !== top; ) {
      const parent: Window = frame.parent;
      if (parent === frame || parent.origin !== self.origin) return false;
      frame = parent;
    }
    return true;
  } catch {
    return false;
  }
}

function visiblePassword(): boolean {
  return [...document.querySelectorAll("input")].some((input) => input.type === "password" && visible(input));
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
const ACTIVE_VIEW_TRANSITION = ":active-view-transition";

function viewTransitionActive(): boolean {
  if (CSS.supports(`selector(${ACTIVE_VIEW_TRANSITION})`) && document.documentElement.matches(ACTIVE_VIEW_TRANSITION)) return true;
  return document.getAnimations().some((animation) => {
    const effect = animation.effect as KeyframeEffect | null;
    return effect?.pseudoElement?.startsWith("::view-transition") ?? false;
  });
}

function shadowOf(element: Element): ShadowRoot | null {
  if (!(element instanceof HTMLElement)) return null;
  const firefox = (element as HTMLElement & { openOrClosedShadowRoot?: ShadowRoot | null }).openOrClosedShadowRoot;
  if (firefox !== undefined) return firefox;
  return chrome.dom?.openOrClosedShadowRoot?.(element) ?? element.shadowRoot;
}

function topLayerIn(root: Document | ShadowRoot, allowed: Element[]): boolean {
  for (const element of root.querySelectorAll(TOP_LAYER)) if (!allowed.includes(element)) return true;
  for (const element of root.querySelectorAll("*")) {
    const inner = shadowOf(element);
    if (inner && topLayerIn(inner, allowed)) return true;
  }
  return false;
}

function modalDialogOf(field: Element): HTMLDialogElement | null {
  const dialog = field.closest("dialog");
  return dialog instanceof HTMLDialogElement && dialog.matches(":modal") ? dialog : null;
}

function dialogChain(dialog: HTMLDialogElement | null): HTMLDialogElement[] {
  const chain: HTMLDialogElement[] = [];
  for (let next = dialog; next; next = next.parentElement?.closest("dialog") ?? null) chain.push(next);
  return chain;
}

function pseudoContent(pseudo: string, element: Element = document.documentElement): boolean {
  return !["none", "normal"].includes(getComputedStyle(element, pseudo).content);
}

function concealed(element: Element): boolean {
  return concealedStyle(getComputedStyle(element));
}

function hiddenByPage(host: HTMLElement, iframe: HTMLIFrameElement, dialog: HTMLDialogElement | null = null): boolean {
  const chain = dialogChain(dialog);
  if (document.fullscreenElement || host.parentNode !== (dialog ?? document.documentElement)) return true;
  if (chain.some((element) => !element.isConnected || !element.matches(":modal"))) return true;
  const own = [host, prompt?.element, menu?.element];
  for (let next = host.nextElementSibling; next; next = next.nextElementSibling) if (!own.includes(next as HTMLElement)) return true;
  for (const element of own) if (element && (pseudoContent("::before", element) || pseudoContent("::after", element))) return true;
  for (let next = host.parentElement; next; next = next.parentElement) if (concealed(next)) return true;
  return (
    concealed(host) ||
    concealed(iframe) ||
    pseudoContent("::before") ||
    pseudoContent("::after") ||
    viewTransitionActive() ||
    topLayerIn(document, [host, ...chain])
  );
}

let menusAllowed = false;
let early: HTMLInputElement | null = null;
let field: HTMLInputElement | null = null;
let marker: { element: HTMLElement; root: ShadowRoot; button: HTMLButtonElement; field: HTMLInputElement } | null = null;
let note: HTMLParagraphElement | null = null;
let menu: {
  element: HTMLElement;
  iframe: HTMLIFrameElement;
  field: HTMLInputElement;
  dialog: HTMLDialogElement | null;
  token: string;
  watch: ReturnType<typeof setInterval>;
  settle: Settle;
} | null = null;
let prompt: {
  element: HTMLElement;
  iframe: HTMLIFrameElement;
  returnTo: HTMLElement | null;
  token: string;
  watch: ReturnType<typeof setInterval>;
  settle: Settle;
} | null = null;
interface Caret {
  start: number | null;
  end: number | null;
}
const typed = new WeakMap<HTMLInputElement, { value: string; secret: boolean; pasted: boolean; caret: Caret; free: boolean }>();
const NAVIGATION = new Set(["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "End", "PageUp", "PageDown"]);
let expected: {
  input: HTMLInputElement;
  before: string;
  start: number | null;
  end: number | null;
  inputTypes: string[];
  text: string | null;
} | null = null;

function drawAt(element: HTMLElement, drawn: DOMRect, button: DOMRect, left: number, top: number): void {
  const moved = (current: string, by: number, size: number) => `${(Number.parseFloat(current) || 0) + by / (size / MARKER || 1)}px`;
  element.style.left = moved(element.style.left, left - drawn.left, button.width);
  element.style.top = moved(element.style.top, top - drawn.top, button.height);
}

function placeMarker(): void {
  if (!marker) return;
  const rect = marker.field.getBoundingClientRect();
  const drawn = marker.button.getBoundingClientRect();
  const left = rect.right - (drawn.width * (MARKER + MARKER_INSET)) / MARKER;
  drawAt(marker.button, drawn, drawn, left, rect.top + Math.max(0, (rect.height - drawn.height) / 2));
}

function menuLeft(rect: DOMRect): number {
  return Math.max(8, Math.min(rect.left, innerWidth - MENU_WIDTH - 8));
}

function hideNote(): void {
  note?.remove();
  note = null;
  marker?.button.removeAttribute("aria-describedby");
}

function placeNote(): void {
  if (!note || !marker) return;
  const rect = marker.field.getBoundingClientRect();
  const drawn = note.getBoundingClientRect();
  drawAt(note, drawn, marker.button.getBoundingClientRect(), menuLeft(rect), menuTop(rect, drawn.height, innerHeight));
}

function showNote(target: HTMLInputElement): void {
  hideNote();
  showMarker(target);
  if (!marker) return;
  note = document.createElement("p");
  note.id = "obsidian-note";
  note.setAttribute("role", "status");
  note.textContent = REFUSED;
  marker.root.append(note);
  placeNote();
  marker.button.setAttribute("aria-describedby", note.id);
  target.focus();
}

function trackMenu(): void {
  if (menu?.settle.moved(menu.iframe.getBoundingClientRect(), performance.now())) void send({ kind: "menu:moved", token: menu.token });
}

function placeMenu(): void {
  if (!menu) return;
  const rect = menu.field.getBoundingClientRect();
  menu.iframe.style.top = `${menuTop(rect, menu.iframe.getBoundingClientRect().height, innerHeight)}px`;
  menu.iframe.style.left = `${menuLeft(rect)}px`;
  trackMenu();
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
  iframe.style.maxHeight = "calc(100vh - 8px)";
  root.append(iframe);
  const dialog = modalDialogOf(target);
  if (dialog) {
    element.setAttribute("popover", "manual");
    dialog.append(element);
    try {
      element.showPopover();
    } catch {
      element.remove();
      showNote(target);
      return;
    }
  } else document.documentElement.append(element);
  if (hiddenByPage(element, iframe, dialog)) {
    element.remove();
    showNote(target);
    return;
  }
  hideNote();
  const watch = setInterval(() => {
    if (menu?.element !== element) return;
    const now = performance.now();
    trackMenu();
    if (!hiddenByPage(element, iframe, dialog)) {
      menu.settle.sample(now);
      return;
    }
    closeMenu(false);
    if (visible(target)) showNote(target);
  }, SETTLE_WATCH_MS);
  menu = { element, iframe, field: target, dialog, token, watch, settle: new Settle(performance.now()) };
  marker?.button.setAttribute("aria-expanded", "true");
  placeMenu();
}

function askMenu(target: HTMLInputElement): void {
  if (window === top) void openMenu(target);
  else showNote(target);
}

function hideMarker(): void {
  hideNote();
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
    if (note) hideNote();
    else if (menu) closeMenu(true);
    else askMenu(target);
  });
  root.append(button);
  target.after(element);
  marker = { element, root, button, field: target };
  placeMarker();
}

function onFocus(event: Event): void {
  if (!event.isTrusted) return;
  if (event.type === "focusin") trackPrompt(false);
  const target = event.target;
  if (!(target instanceof HTMLInputElement) || !isLoginField(target)) return;
  if (!menusAllowed) {
    early = target;
    return;
  }
  field = target;
  showMarker(target);
}

function onKeydown(event: KeyboardEvent): void {
  if (!event.isTrusted) return;
  if (event.key === "Escape" && event.target === marker?.element) hideNote();
  if (event.target !== field || !field) return;
  if (event.key === "ArrowDown" && !event.altKey && !event.ctrlKey && !event.metaKey) {
    event.preventDefault();
    if (menu) menu.iframe.focus();
    else askMenu(field);
  } else if (event.key === "Escape") {
    hideNote();
    if (!menu) return;
    if (menu.dialog) event.preventDefault();
    closeMenu(false);
  }
}

function fill(message: Extract<TabMessage, { kind: "fill" }>): boolean {
  if (self.origin !== message.origin || (message.doc !== null && message.doc !== DOCUMENT_TOKEN)) return false;
  trackMenu();
  if (message.fromMenu) {
    const target = menu?.field;
    const hidden = Boolean(menu && hiddenByPage(menu.element, menu.iframe, menu.dialog));
    if (
      !menu?.settle.settled(performance.now()) ||
      !insideViewport(menu.iframe.getBoundingClientRect(), innerWidth, innerHeight) ||
      hidden
    ) {
      closeMenu(!hidden);
      if (hidden && target) showNote(target);
      return false;
    }
  }
  const fields: LoginFields | null = message.fromMenu && menu ? fieldsAround(menu.field) : bestLoginFields();
  if (!fields) return false;
  let filled = false;
  if (message.username !== null && fields.username && visible(fields.username)) {
    setValue(fields.username, message.username);
    typed.set(fields.username, { value: message.username, secret: false, pasted: false, caret: selection(fields.username), free: false });
    filled = true;
  }
  if (message.password !== null) {
    const targets = message.username === null ? fields.passwords : fields.passwords.slice(0, 1);
    for (const input of targets.filter(visible)) {
      setValue(input, message.password);
      typed.set(input, { value: message.password, secret: input.type === "password", pasted: false, caret: selection(input), free: false });
      filled = true;
    }
  }
  closeMenu(true);
  return filled;
}

let lastSubmitted = "";

function typedValue(input: HTMLInputElement | null | undefined): string | null {
  const entry = input ? typed.get(input) : undefined;
  return input && entry?.value === input.value ? input.value : null;
}

function typedPassword(input: HTMLInputElement): boolean {
  return input.type === "password" && input.value !== "" && typedValue(input) !== null && typed.get(input)?.secret === true;
}

function capture(inputs: Iterable<HTMLInputElement>, known?: HTMLInputElement | null): boolean {
  const password = [...inputs].find(typedPassword);
  if (!password) return false;
  const usernameField = known === undefined ? fieldsAround(password).username : known;
  const username = typedValue(usernameField) ?? "";
  const pasted = typed.get(password)?.pasted === true || (username !== "" && usernameField && typed.get(usernameField)?.pasted === true);
  const key = `${username}\n${password.value}`;
  if (key === lastSubmitted) return true;
  lastSubmitted = key;
  void send({ kind: "page:submitted", username, password: password.value, pasted: Boolean(pasted) });
  return true;
}

function reportMissed(): void {
  const held = [...document.querySelectorAll("input")].some(
    (input) =>
      input.value !== "" &&
      (input.type === "password" || typed.get(input)?.secret === true) &&
      !lastSubmitted.endsWith(`\n${input.value}`) &&
      visible(input),
  );
  if (held) void send({ kind: "page:missed" });
}

const BUTTONS = "button, input[type=submit], input[type=button], input[type=image], [role=button]";
const SUBMIT_CONTROLS = "button:not([type]), button[type=submit], input[type=submit], input[type=image]";
const CANDIDATE_MS = 5000;
let candidate: { field: HTMLInputElement; username: HTMLInputElement | null; watch: ReturnType<typeof setInterval> } | null = null;

function dropCandidate(): void {
  if (candidate) clearInterval(candidate.watch);
  candidate = null;
}

function candidateField(): HTMLInputElement | null {
  const passwords = [...document.querySelectorAll("input")].filter((input) => input.type === "password" && visible(input));
  if (passwords.length !== 1) return null;
  const password = passwords[0];
  if (!typedPassword(password) || password.form?.querySelector(SUBMIT_CONTROLS)) return null;
  return lastSubmitted.endsWith(`\n${password.value}`) ? null : password;
}

function sendCandidate(): void {
  const entry = candidate;
  dropCandidate();
  if (entry) capture([entry.field], entry.username);
}

function markCandidate(): void {
  dropCandidate();
  const target = candidateField();
  if (!target) return;
  const deadline = performance.now() + CANDIDATE_MS;
  const watch = setInterval(() => {
    if (candidate?.field !== target) return;
    if (performance.now() >= deadline) dropCandidate();
    else if (!target.isConnected || !visible(target)) sendCandidate();
  }, 100);
  candidate = { field: target, username: fieldsAround(target).username, watch };
}

function reoffer(token: string): void {
  if (!prompt || prompt.token !== token) return;
  lastSubmitted = "";
  capture(document.querySelectorAll("input"));
}

function showPrompt(token: string): void {
  if (window !== top || prompt?.token === token) return;
  closePrompt();
  const { element, root } = host("obsidian-prompt");
  const iframe = frame("save-prompt.html", token, "Obsidian save prompt");
  iframe.style.top = `${PROMPT_INSET}px`;
  iframe.style.right = `${PROMPT_INSET}px`;
  iframe.style.height = `${PROMPT_HEIGHT}px`;
  iframe.style.maxHeight = `calc(100vh - ${2 * PROMPT_INSET}px)`;
  iframe.style.maxWidth = `calc(100vw - ${2 * PROMPT_INSET}px)`;
  root.append(iframe);
  document.documentElement.append(element);
  const watch = setInterval(() => {
    if (prompt?.element === element) trackPrompt();
  }, SETTLE_WATCH_MS);
  prompt = { element, iframe, returnTo: null, token, watch, settle: new Settle(performance.now()) };
  trackPrompt();
}

function placePrompt(): void {
  if (!prompt) return;
  const active = document.activeElement;
  if (active === prompt.element || active === menu?.element || active === document.body || active === document.documentElement) return;
  const target = marker && active === marker.element ? marker.field : active;
  if (!(target instanceof HTMLElement)) return;
  prompt.returnTo = target;
  const rect = target.getBoundingClientRect();
  const { iframe } = prompt;
  const below = document.documentElement.clientHeight - rect.bottom;
  const overlaps = rect.right > iframe.getBoundingClientRect().left - PROMPT_INSET && rect.top < PROMPT_HEIGHT + 2 * PROMPT_INSET;
  const bottom = overlaps && below > rect.top;
  const room = Math.max(rect.top, below) - 2 * PROMPT_INSET;
  iframe.style.top = bottom ? "auto" : `${PROMPT_INSET}px`;
  iframe.style.bottom = bottom ? `${PROMPT_INSET}px` : "auto";
  iframe.style.height = `${overlaps ? Math.min(PROMPT_HEIGHT, Math.max(160, room)) : PROMPT_HEIGHT}px`;
}

function trackPrompt(watched = true): void {
  if (!prompt) return;
  placePrompt();
  const now = performance.now();
  const box = prompt.iframe.getBoundingClientRect();
  prompt.settle.moved(box, now);
  if (!insideViewport(box, innerWidth, innerHeight) || hiddenByPage(prompt.element, prompt.iframe)) prompt.settle.restart(now);
  else if (watched) prompt.settle.sample(now);
}

function promptShown(key: string): boolean {
  if (!prompt || prompt.token.split(".")[0] !== key) return false;
  trackPrompt();
  return prompt.settle.settled(performance.now());
}

function resize(token: string, height: number): void {
  const target = menu?.token === token ? menu.iframe : null;
  const value = `${Math.min(Math.max(0, height), 600)}px`;
  if (!target || target.style.height === value) return;
  target.style.height = value;
  placeMenu();
}

function selection(input: HTMLInputElement): Caret {
  try {
    return { start: input.selectionStart, end: input.selectionEnd };
  } catch {
    return { start: null, end: null };
  }
}

function expectInput(event: Event, inputTypes: string[], text: string | null): void {
  const input = event.target;
  if (!event.isTrusted || !(input instanceof HTMLInputElement)) {
    expected = null;
    return;
  }
  const hint = { input, before: input.value, ...selection(input), inputTypes, text };
  expected = hint;
  setTimeout(() => {
    if (expected === hint) expected = null;
  });
}

function singleLine(text: string | undefined): string {
  return (text ?? "").replace(/[\r\n]/g, "");
}

function allowCaretMove(event: Event): void {
  const entry = event.isTrusted && event.target instanceof HTMLInputElement ? typed.get(event.target) : undefined;
  if (entry) entry.free = true;
}

function onTypingKey(event: KeyboardEvent): void {
  if (event.isComposing || event.key === "Process") expectInput(event, ["insertCompositionText"], null);
  else if (event.key === "Backspace" || event.key === "Delete") expectInput(event, ["delete"], "");
  else if (NAVIGATION.has(event.key) || ((event.ctrlKey || event.metaKey) && !event.altKey && event.key.toLowerCase() === "a")) {
    expected = null;
    allowCaretMove(event);
  } else if ([...event.key].length === 1 && !event.metaKey && !(event.ctrlKey && !event.altKey))
    expectInput(event, ["insertText"], event.key);
  else expected = null;
}

function replaced(before: string, after: string, text: string, start: number | null, end: number | null): boolean {
  if (start !== null && end !== null) return after === before.slice(0, start) + text + before.slice(end);
  const kept = after.length - text.length;
  if (kept < 0 || kept > before.length) return false;
  for (let at = 0; at <= kept; at++) {
    const tail = kept - at;
    if (
      after.slice(0, at) === before.slice(0, at) &&
      after.slice(at, at + text.length) === text &&
      after.slice(at + text.length) === before.slice(before.length - tail) &&
      at <= before.length - tail
    )
      return true;
  }
  return false;
}

function deleted(before: string, after: string): boolean {
  if (after.length >= before.length) return false;
  let at = 0;
  while (at < after.length && after[at] === before[at]) at++;
  return after.slice(at) === before.slice(at + before.length - after.length);
}

function onInput(event: Event): void {
  const input = event.target;
  if (!(input instanceof HTMLInputElement)) return;
  if (event.isTrusted && input === marker?.field) hideNote();
  const hint = expected?.input === input ? expected : null;
  if (hint) expected = null;
  const { inputType, data } = event as InputEvent;
  const previous = typed.get(input);
  const text = hint?.text === null ? (data ?? "") : hint?.text;
  const fresh = hint !== null && (hint.before === "" || (hint.start === 0 && hint.end === hint.before.length));
  const free = fresh || previous?.free === true;
  const atEnd = hint !== null && hint.start === null && !free;
  const matches =
    hint !== null &&
    text !== undefined &&
    hint.inputTypes.some((kind) => inputType?.startsWith(kind)) &&
    (hint.text === null || hint.inputTypes[0] !== "insertText" || data === hint.text) &&
    (text === "" && hint.start === hint.end
      ? atEnd
        ? input.value.length < hint.before.length && hint.before.startsWith(input.value)
        : deleted(hint.before, input.value)
      : hint.text === null
        ? replaced(hint.before, input.value, text, null, null)
        : atEnd
          ? replaced(hint.before, input.value, text, hint.before.length, hint.before.length)
          : replaced(hint.before, input.value, text, hint.start, hint.end));
  const steady = previous?.value === hint?.before && (free || (previous?.caret.start === hint?.start && previous?.caret.end === hint?.end));
  const explained = event.isTrusted && matches && (fresh || steady);
  if (!explained) {
    typed.delete(input);
    return;
  }
  const secret = input.type === "password" && (fresh || previous?.secret === true);
  const pasted = inputType.startsWith("insertFromPaste") || (!fresh && previous?.pasted === true);
  typed.set(input, { value: input.value, secret, pasted, caret: selection(input), free: false });
}

function closePrompt(refocus = false): void {
  if (!prompt) return;
  const { element, returnTo, watch } = prompt;
  const restore = refocus && document.hasFocus() && document.activeElement === element;
  clearInterval(watch);
  prompt = null;
  element.remove();
  if (restore && returnTo && document.contains(returnTo)) returnTo.focus();
}

function start(): void {
  if (window.obsidianContent) return;
  window.obsidianContent = true;
  chrome.runtime.onMessage.addListener((message: TabMessage, sender, reply) => {
    if (sender.id !== chrome.runtime.id || sender.tab) return;
    if (message.kind === "fill") reply(fill(message));
    else if (message.kind === "menu:close") closeMenu(message.refocus);
    else if (message.kind === "prompt:show")
      void send<string | null>({ kind: "page:prompt" }).then((token) => {
        if (token) showPrompt(token);
      });
    else if (message.kind === "prompt:close") closePrompt(true);
    else if (message.kind === "prompt:reoffer") reoffer(message.token);
    else if (message.kind === "prompt:shown") reply(promptShown(message.token));
    else if (message.kind === "frame:height") resize(message.token, message.height);
    else if (message.kind === "probe")
      reply({ doc: DOCUMENT_TOKEN, origin: self.origin, chain: sameOriginChain(), password: visiblePassword() });
  });
  document.addEventListener("focusin", onFocus, true);
  document.addEventListener(
    "focusout",
    (event) => {
      const next = event.relatedTarget;
      if (note && next !== marker?.field && next !== marker?.element) hideNote();
    },
    true,
  );
  document.addEventListener("pointerdown", onFocus, true);
  document.addEventListener("pointerdown", allowCaretMove, true);
  document.addEventListener("keydown", onKeydown, true);
  document.addEventListener("keydown", onTypingKey, true);
  document.addEventListener(
    "paste",
    (event) => expectInput(event, ["insertFromPaste"], singleLine(event.clipboardData?.getData("text/plain"))),
    true,
  );
  document.addEventListener("cut", (event) => expectInput(event, ["deleteByCut"], ""), true);
  document.addEventListener("input", onInput, true);
  document.addEventListener(
    "click",
    (event) => {
      if (!event.isTrusted) return;
      const target = event.target as Element | null;
      const control = target?.closest?.("button, input");
      if (
        (control instanceof HTMLButtonElement || control instanceof HTMLInputElement) &&
        control.form &&
        (control.type === "submit" || (control instanceof HTMLInputElement && control.type === "image"))
      ) {
        if (capture(control.form.querySelectorAll("input"))) return;
      }
      if (!target?.closest?.(BUTTONS)) return;
      markCandidate();
      reportMissed();
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (event) => {
      const input = event.target;
      if (!event.isTrusted || event.isComposing || event.key !== "Enter" || !(input instanceof HTMLInputElement)) return;
      if (!capture(input.form ? input.form.querySelectorAll("input") : [input])) reportMissed();
    },
    true,
  );
  const place = (event: Event) => {
    if (!event.isTrusted) return;
    placeMarker();
    placeMenu();
    placeNote();
    trackPrompt(false);
  };
  addEventListener("scroll", place, { capture: true, passive: true });
  addEventListener("resize", place, { passive: true });
  addEventListener("pagehide", () => {
    sendCandidate();
    closePrompt();
  });
  greet(false);
  addEventListener("pageshow", (event: PageTransitionEvent) => {
    if (event.persisted) greet(true);
  });
}

function greet(restored: boolean): void {
  const chain = sameOriginChain();
  void send<{ menus: boolean; prompt: string | null }>({ kind: "page:hello", chain }).then((hello) => {
    menusAllowed = Boolean(hello?.menus) && (window === top || chain);
    if (hello?.prompt) showPrompt(hello.prompt);
    else if (restored) closePrompt();
    const active = document.activeElement;
    if (!menusAllowed || !(active instanceof HTMLInputElement) || !isLoginField(active)) return;
    field = active;
    if (active === early) showMarker(active);
  });
}

start();
