const TEXT_TYPES = new Set(["text", "email", "tel", ""]);
const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value")?.set;

export function visible(input: HTMLInputElement): boolean {
  if (input.disabled || input.readOnly || input.type === "hidden") return false;
  const rect = input.getBoundingClientRect();
  if (rect.width < 2 || rect.height < 2) return false;
  const style = getComputedStyle(input);
  return style.visibility !== "hidden" && style.display !== "none" && Number(style.opacity) > 0.1;
}

function inputsOf(scope: ParentNode): HTMLInputElement[] {
  return [...scope.querySelectorAll("input")].filter(visible);
}

function scopeOf(input: HTMLInputElement): ParentNode {
  return input.form ?? input.ownerDocument;
}

export interface LoginFields {
  username: HTMLInputElement | null;
  passwords: HTMLInputElement[];
}

export function fieldsAround(input: HTMLInputElement): LoginFields {
  const inputs = inputsOf(scopeOf(input));
  const passwords = inputs.filter((entry) => entry.type === "password");
  const first = input.type === "password" ? input : passwords[0];
  const before = first ? inputs.slice(0, inputs.indexOf(first)) : inputs;
  const username = input.type !== "password" ? input : ([...before].reverse().find((entry) => TEXT_TYPES.has(entry.type)) ?? null);
  return { username, passwords };
}

export function isLoginField(input: HTMLInputElement): boolean {
  if (!visible(input)) return false;
  if (input.type === "password") return true;
  if (!TEXT_TYPES.has(input.type)) return false;
  return fieldsAround(input).passwords.length > 0 && fieldsAround(input).username === input;
}

export function wantsNewPassword(input: HTMLInputElement): boolean {
  if (input.type !== "password") return false;
  return input.autocomplete === "new-password" || fieldsAround(input).passwords.length >= 2;
}

export function bestLoginFields(): LoginFields | null {
  const password = inputsOf(document).find((entry) => entry.type === "password");
  return password ? fieldsAround(password) : null;
}

export function setValue(input: HTMLInputElement, value: string): void {
  input.focus();
  if (valueSetter) valueSetter.call(input, value);
  else input.value = value;
  input.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
}
