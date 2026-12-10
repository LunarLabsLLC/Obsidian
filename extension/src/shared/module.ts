import init from "obsidian-vault";

let ready: Promise<unknown> | undefined;

export function loadModule(): Promise<unknown> {
  if (!ready) ready = init({ module_or_path: chrome.runtime.getURL("obsidian-vault_bg.wasm") });
  return ready;
}
