import { deletionTargetDate, formatDeletionDate, serverHost } from "../shared/deletion.ts";
import type { SettingsRequest, SettingsState } from "../shared/messages.ts";
import { announce, dialog, h, icon } from "../shared/ui/ui.ts";

type Deletion = NonNullable<SettingsState["deletion"]>;

function ask<T>(request: SettingsRequest): Promise<T> {
  return chrome.runtime.sendMessage(request);
}

function failureText(error: unknown): string {
  const code = error && typeof error === "object" && "code" in error ? String((error as { code: string }).code) : "";
  switch (code) {
    case "wrong-password":
      return "That master password did not match. Try again.";
    case "needs-secret-key":
    case "bad-secret-key":
      return "Lock the vault and unlock with your master password and the Secret Key from your recovery kit.";
    case "unreachable":
      return "Could not reach the server. Check your connection and try again.";
    case "sync-unavailable":
      return "The server is temporarily unavailable. Try again in a moment.";
    default:
      return "Could not request account deletion. Try again.";
  }
}

function fieldError(text: string): HTMLElement {
  return h("p", { class: "field__error", id: "delete-account-error", role: "alert" }, icon("status.danger", 14), h("span", { text }));
}

function bannerBody(...kids: (Node | string | false | null)[]): HTMLElement {
  return h("div", { class: "maintenance-notice grow" }, ...kids);
}

export function deletionBanner(
  state: Pick<SettingsState, "server" | "deletion" | "accountGone">,
  onKeep: () => void,
  onCheck: () => void,
  onSaveCopy: () => void,
): HTMLElement | null {
  if (!state.server) return null;
  const host = serverHost(state.server);
  if (state.accountGone) {
    return h(
      "div",
      { class: "banner status--danger", role: "alert" },
      icon("status.danger"),
      bannerBody(
        h("strong", { text: `This account was deleted on ${host}.` }),
        h("div", { text: "Your vault stays in this browser until you remove it. Save a copy before removing it." }),
        h(
          "div",
          { class: "cluster deletion-banner__actions" },
          h("button", { type: "button", class: "btn", text: "Save a copy", onclick: onSaveCopy }),
        ),
      ),
    );
  }
  const deletion = state.deletion;
  if (deletion?.pending) {
    const verb = deletion.pending.action === "schedule" ? "delete" : "keep";
    return h(
      "div",
      { class: "banner status--warning", role: "status" },
      icon("status.warning"),
      bannerBody(
        h("strong", { text: "Account deletion status unknown" }),
        h("div", {
          text: `Obsidian could not confirm whether your request to ${verb} your account reached ${host}. Nothing is assumed until the server answers.`,
        }),
        h(
          "div",
          { class: "cluster deletion-banner__actions" },
          h("button", {
            type: "button",
            class: "btn",
            text: "Check again",
            onclick: onCheck,
          }),
          deletion.pending.action === "schedule" &&
            h("button", { type: "button", class: "btn", text: "Keep the account", onclick: onKeep }),
        ),
      ),
    );
  }
  if (deletion?.dueAt != null) {
    return h(
      "div",
      { class: "banner status--warning", role: "status" },
      icon("status.warning"),
      bannerBody(
        h("strong", { text: `Your Obsidian account is set to be deleted on ${formatDeletionDate(deletion.dueAt)}.` }),
        h("div", {
          text: `Your vault is deleted from ${host} then.${
            deletion.blockingOrgs.length > 0 ? " Deletion waits while you are the only owner of an organization with other members." : ""
          }`,
        }),
        h(
          "div",
          { class: "cluster deletion-banner__actions" },
          h("button", {
            type: "button",
            class: "btn",
            text: "Keep the account",
            onclick: onKeep,
          }),
        ),
      ),
    );
  }
  return null;
}

export function openDeleteAccountDialog(state: SettingsState, onChanged: () => Promise<void>, onSaveCopy: () => void): void {
  const host = state.server ? serverHost(state.server) : "";
  let view: Deletion | null = state.deletion;
  let loading = true;
  let loadError = "";
  let password = "";
  let shown = false;
  let failure = "";
  let busy = false;
  const body = h("div", { class: "stack stack--16" });
  const foot = h("div", { class: "dialog__foot" });
  const box = dialog("Delete your account?", body, []);
  box.classList.add("dialog--wide");
  box.querySelector(".dialog__foot")?.replaceWith(foot);

  const close = () => box.close();

  const draw = () => {
    const pending = view?.pending ?? null;
    const scheduled = view?.dueAt ?? null;
    const blocking = view?.blockingOrgs ?? [];
    const resolved = view?.resolved ?? null;
    const title =
      loading || loadError
        ? "Delete your account?"
        : pending
          ? "Account deletion status unknown"
          : scheduled != null
            ? "Account set to be deleted"
            : blocking.length > 0
              ? "You cannot delete your account yet"
              : "Delete your account?";
    const heading = box.querySelector("h2");
    if (heading) heading.textContent = title;
    if (loading) {
      body.replaceChildren(
        h(
          "div",
          { class: "cluster" },
          h("span", { class: "spinner" }),
          h("span", { class: "c-secondary", text: "Checking account status…" }),
        ),
      );
      foot.replaceChildren(h("button", { type: "button", class: "btn", text: "Cancel", onclick: close }));
      return;
    }
    if (loadError) {
      body.replaceChildren(
        h("div", { class: "banner status--danger", role: "alert" }, icon("status.danger"), h("span", { text: loadError })),
      );
      foot.replaceChildren(
        h("button", { type: "button", class: "btn", text: "Close", onclick: close }),
        h("button", { type: "button", class: "btn btn--primary", text: "Try again", onclick: () => void refresh() }),
      );
      return;
    }
    if (pending) {
      body.replaceChildren(
        h(
          "div",
          { class: "banner status--warning", role: "status" },
          icon("status.warning"),
          h("span", {
            text: `Obsidian could not confirm whether your request to ${pending.action === "schedule" ? "delete" : "keep"} your account reached ${host}. Nothing is assumed until the server answers.`,
          }),
        ),
        ...(failure ? [fieldError(failure)] : []),
      );
      foot.replaceChildren(
        ...[
          h("button", { type: "button", class: "btn", disabled: busy, text: "Close", onclick: close }),
          pending.action === "schedule" &&
            h("button", { type: "button", class: "btn", disabled: busy, text: "Keep the account", onclick: () => void keepAccount() }),
          h("button", { type: "button", class: "btn btn--primary", disabled: busy, text: "Check again", onclick: () => void refresh() }),
        ].filter((node): node is HTMLButtonElement => Boolean(node)),
      );
      return;
    }
    if (scheduled != null) {
      body.replaceChildren(
        h("p", {
          text: `Your Obsidian account is set to be deleted on ${formatDeletionDate(scheduled)}. Your vault is deleted from ${host} then.`,
        }),
        ...(failure ? [fieldError(failure)] : []),
      );
      foot.replaceChildren(
        h("button", { type: "button", class: "btn", disabled: busy, text: "Close", onclick: close }),
        h("button", {
          type: "button",
          class: "btn btn--primary",
          disabled: busy,
          text: "Keep the account",
          onclick: () => void keepAccount(),
        }),
      );
      return;
    }
    if (blocking.length > 0) {
      body.replaceChildren(
        h("p", {
          text: `You are the only owner of ${blocking.length === 1 ? "an organization" : "organizations"} with other members. Make someone else an owner before you delete your account.`,
        }),
        h(
          "ul",
          { class: "def-list" },
          blocking.map((org) =>
            h(
              "li",
              null,
              icon("nav.organization"),
              h(
                "div",
                null,
                h("strong", { text: "An organization you own" }),
                h("span", { text: "Other members have access to its vaults." }),
                h("span", { class: "t-code", text: org }),
              ),
            ),
          ),
        ),
        h("p", { class: "c-secondary", text: "If you remove the other members instead, they lose the organization’s shared vaults." }),
      );
      foot.replaceChildren(h("button", { type: "button", class: "btn btn--primary", text: "Back", onclick: close }));
      return;
    }
    const resolutionNote =
      resolved?.outcome === "expired"
        ? "Your previous deletion request expired before it ran. Nothing changed. Enter your master password to request it again."
        : resolved?.outcome === "superseded"
          ? "Your previous deletion request was stopped by a cancellation. Your account stays."
          : resolved?.outcome === "missing"
            ? "The receipt for your previous deletion request is no longer on the server. Confirm below if you still want to delete your account."
            : null;
    const input = h("input", {
      id: "delete-account-password",
      type: shown ? "text" : "password",
      class: "t-secret",
      autocomplete: "current-password",
      value: password,
      readonly: busy,
      "aria-invalid": failure ? "true" : undefined,
      "aria-describedby": failure ? "delete-account-error" : undefined,
      oninput: (event: Event) => {
        password = (event.target as HTMLInputElement).value;
        failure = "";
      },
    });
    const reveal = h(
      "button",
      {
        type: "button",
        class: "icon-btn",
        "aria-label": `${shown ? "Hide" : "Show"} master password`,
        "aria-pressed": String(shown),
        "aria-controls": "delete-account-password",
        disabled: busy,
        onclick: () => {
          shown = !shown;
          paint();
        },
      },
      icon(shown ? "action.conceal" : "action.reveal", 20),
    );
    const nodes: Node[] = [
      h("p", {
        class: "c-secondary",
        text: `It is deleted on ${deletionTargetDate()}. Until then, any device that is logged in can stop it.`,
      }),
    ];
    if (resolutionNote) {
      nodes.push(
        h("div", { class: "banner status--warning", role: "status" }, icon("status.warning"), h("span", { text: resolutionNote })),
      );
    }
    nodes.push(
      h(
        "ul",
        { class: "def-list" },
        h(
          "li",
          null,
          icon("enforce.server"),
          h(
            "div",
            null,
            h("strong", { text: `Your vault is deleted from ${host}` }),
            h("span", { text: "Items, attached files and share links. Each device keeps its copy until you log out there." }),
          ),
        ),
        h(
          "li",
          null,
          icon("state.shared"),
          h(
            "div",
            null,
            h("strong", { text: "People you share with keep what is on their devices" }),
            h("span", { text: "You leave the vaults and organizations you share." }),
          ),
        ),
        h(
          "li",
          null,
          icon("nav.organization"),
          h(
            "div",
            null,
            h("strong", { text: "Organizations with no other members are deleted with it" }),
            h("span", { text: `Organizations you own that have no other members are deleted from ${host} too.` }),
          ),
        ),
      ),
      h(
        "div",
        { class: "deletion-backup" },
        h("span", { class: "c-secondary t-body-sm", text: "Save a copy before you delete your account." }),
        h("button", { type: "button", class: "btn", disabled: busy, text: "Save a copy", onclick: onSaveCopy }),
      ),
      h(
        "div",
        { class: "field" },
        h("label", { class: "field__label", for: "delete-account-password", text: "Master password" }),
        h("div", { class: "input-box" }, input, reveal),
        ...(failure ? [fieldError(failure)] : []),
      ),
    );
    body.replaceChildren(...nodes);
    foot.replaceChildren(
      h("button", { type: "button", class: "btn", disabled: busy, text: "Keep the account", onclick: close }),
      h("button", {
        type: "button",
        class: "btn btn--danger",
        disabled: busy,
        text: "Delete account",
        onclick: () => void submit(),
      }),
    );
    input.focus();
  };

  const paint = () => {
    draw();
    if (!body.contains(document.activeElement)) foot.querySelector<HTMLElement>("button:not(:disabled)")?.focus();
  };

  const refresh = async () => {
    loading = true;
    loadError = "";
    paint();
    try {
      const next = await ask<Deletion | { error: string } | null>({ kind: "settings:deletion-status" });
      if (!box.open) return;
      if (next && "error" in next) {
        if (next.error === "locked") return close();
        if (next.error === "account-gone") {
          close();
          await onChanged();
          return;
        }
        loadError = next.error === "unreachable" ? `Could not reach ${host}. Check your connection and try again.` : failureText(next);
      } else if (next) {
        view = next;
      }
    } catch {
      if (!box.open) return;
      loadError = `Could not reach ${host}. Check your connection and try again.`;
    } finally {
      loading = false;
      if (box.open) paint();
    }
  };

  const submit = async () => {
    if (busy) return;
    if (!password) {
      failure = "Enter your master password.";
      paint();
      return;
    }
    busy = true;
    failure = "";
    paint();
    try {
      const next = await ask<Deletion | { error: string; message?: string }>({ kind: "settings:deletion-schedule", password });
      password = "";
      shown = false;
      if (!box.open) return;
      if ("error" in next) {
        if (next.error === "locked") return close();
        if (next.error === "account-gone") {
          close();
          await onChanged();
          return;
        }
        failure = failureText(next);
        return;
      }
      view = next;
      await onChanged();
      if (next.dueAt != null) {
        announce(`Account set to be deleted on ${formatDeletionDate(next.dueAt)}`);
        close();
      }
    } catch {
      failure = "Could not request account deletion. Try again.";
    } finally {
      busy = false;
      password = "";
      shown = false;
      if (box.open) paint();
    }
  };

  const keepAccount = async () => {
    if (busy) return;
    busy = true;
    failure = "";
    paint();
    try {
      const next = await ask<Deletion | { error: string; message?: string }>({ kind: "settings:deletion-cancel" });
      if (!box.open) return;
      if ("error" in next) {
        if (next.error === "locked") return close();
        if (next.error === "account-gone") {
          close();
          await onChanged();
          return;
        }
        failure = failureText(next);
        return;
      }
      view = next;
      await onChanged();
      if (!next.pending && next.dueAt == null) {
        announce("Your account stays");
        close();
      }
    } catch {
      failure = "Could not request account deletion. Try again.";
    } finally {
      busy = false;
      if (box.open) paint();
    }
  };

  paint();
  void refresh();
}
