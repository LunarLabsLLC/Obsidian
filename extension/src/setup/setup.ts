import { looksLikeStore, readStore, writeStore } from "../shared/store.ts";
import { h, icon, mark } from "../shared/ui/ui.ts";

const root = document.getElementById("setup") as HTMLElement;
const MAX_BYTES = 256 * 1024 * 1024;

function message(kind: "danger" | "success", text: string): HTMLElement {
  return h(
    "p",
    { class: `banner status--${kind}`, role: kind === "danger" ? "alert" : "status" },
    icon(`status.${kind}`),
    h("span", { text }),
  );
}

async function render(): Promise<void> {
  const existing = await readStore();
  const status = h("div", { id: "status" });
  const input = h("input", { id: "file", type: "file", class: "sr-only" });
  const choose = h("label", { for: "file", class: "btn btn--primary", text: "Choose a vault file" });
  input.addEventListener("change", async () => {
    const file = input.files?.[0];
    if (!file) return;
    if (file.size > MAX_BYTES) return status.replaceChildren(message("danger", "That file is too large to be an Obsidian vault."));
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (!looksLikeStore(bytes)) return status.replaceChildren(message("danger", "That file is not an Obsidian vault file."));
    if (await readStore()) return status.replaceChildren(message("danger", "This browser already has a vault. It was not replaced."));
    await writeStore(bytes);
    choose.remove();
    status.replaceChildren(
      message("success", "Vault added. Open Obsidian from the browser toolbar and unlock it with your master password."),
    );
  });
  root.replaceChildren(
    h(
      "div",
      { class: "stack stack--16" },
      mark(32),
      h("h1", { class: "t-heading", text: "Open an Obsidian vault file" }),
      existing
        ? message("success", "This browser already has a vault. Open Obsidian from the browser toolbar to unlock it.")
        : h(
            "div",
            { class: "stack stack--16" },
            h("p", {
              class: "c-secondary",
              text: "The file stays encrypted. It is unlocked only in the toolbar popup, with your master password.",
            }),
            h("div", null, input, choose),
          ),
      status,
    ),
  );
}

void render();
