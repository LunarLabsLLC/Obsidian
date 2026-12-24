export type CopyField = "username" | "password" | "totp";

export interface Candidate {
  id: string;
  vault: string;
  title: string;
  username: string | null;
  url: string | null;
  host: string | null;
  port: string | null;
  fills: boolean;
  exact: boolean;
  hasPassword: boolean;
  hasTotp: boolean;
}

export interface DetailField {
  name: string;
  type: string;
  concealed: boolean;
  value: string | null;
}

export interface Detail extends Candidate {
  vaultName: string;
  type: string;
  fields: DetailField[];
}

export interface VaultInfo {
  id: string;
  name: string;
}

export interface TabAddress {
  host: string | null;
  scheme: string | null;
  port: string | null;
}

export interface DetailResponse extends TabAddress {
  detail: Detail;
}

export interface PendingSummary {
  host: string;
  secondsLeft: number;
}

export interface PopupState {
  hasVault: boolean;
  unlocked: boolean;
  unreadable: boolean;
  needsSecretKey: boolean;
  pending: PendingSummary | null;
  open: { vault: string; id: string } | null;
  server: string | null;
  deletion: SettingsState["deletion"];
  accountGone: boolean;
}

export type Notice =
  | { kind: "saved"; host: string; port: string | null; address: boolean; vault: string }
  | { kind: "update"; title: string }
  | { kind: "updated"; title: string }
  | { kind: "update-choice"; host: string }
  | { kind: "save-waiting"; host: string }
  | { kind: "already-saved"; title: string };

export interface ListResponse {
  host: string | null;
  scheme: string | null;
  port: string | null;
  items: Candidate[];
  vaults: VaultInfo[];
  recent: string[];
  notice: Notice | null;
  never: string | null;
  missed: boolean;
}

export interface Settings {
  lockMinutes: number;
  clearSeconds: number | null;
  offer: boolean;
}

export interface SettingsState {
  unlocked: boolean;
  hasVault: boolean;
  settings: Settings;
  sites: string[] | null;
  siteCount: number;
  vault: { added: number | null; bytes: number; unreadable: boolean } | null;
  secretKey: { kept: boolean; since: number | null } | null;
  server: string | null;
  account: string | null;
  deletion: {
    dueAt: number | null;
    blockingOrgs: string[];
    pending: { id: string; action: "schedule" | "cancel"; expiresAt: number | null; legacyUnknown: boolean } | null;
    resolved: { action: "schedule" | "cancel"; outcome: string; dueAt: number | null } | null;
  } | null;
  accountGone: boolean;
  deletionError: string | null;
}

export interface GeneratorOptions {
  kind: "password" | "passphrase";
  length: number;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  words: number;
  capitalize: boolean;
  includeDigit: boolean;
}

export interface Generated {
  value: string;
  bits: number;
}

export type MenuState = "locked" | "matches" | "none" | "new-password";

export interface MenuView {
  state: MenuState;
  host: string;
  items: { id: string; title: string; username: string | null }[];
}

export type PromptState = "save" | "update" | "known" | "saved" | "updated" | "never" | "locked" | "expired";

export interface PromptView {
  state: PromptState;
  host: string;
  url: string;
  username: string;
  password: string;
  title: string;
  vaults: VaultInfo[];
  savedTo: string;
  item: { title: string; username: string | null } | null;
  choices: { title: string; username: string | null }[];
  site: string;
  canOpen: boolean;
  secondsLeft: number;
}

export type PopupRequest =
  | { kind: "popup:state" }
  | { kind: "popup:unlock"; password: string }
  | { kind: "popup:lock" }
  | { kind: "popup:deletion-cancel" }
  | { kind: "popup:deletion-status" }
  | { kind: "popup:list"; query: string; vault: string | null }
  | { kind: "popup:detail"; id: string; vault: string }
  | { kind: "popup:reveal"; id: string; vault: string; field: string }
  | { kind: "popup:totp"; id: string; vault: string }
  | { kind: "popup:copied"; id?: string; vault?: string }
  | { kind: "popup:fill"; id: string; vault: string }
  | { kind: "popup:exact"; id: string; vault: string; exact: boolean }
  | { kind: "popup:add"; vault: string; title: string; username: string; password: string; url: string }
  | { kind: "popup:undo" }
  | { kind: "popup:ask-again" }
  | { kind: "generate"; options: GeneratorOptions };

export type PageRequest =
  | { kind: "page:hello"; chain: boolean }
  | { kind: "page:prompt" }
  | { kind: "page:menu"; newPassword: boolean }
  | { kind: "page:submitted"; username: string; password: string; pasted: boolean }
  | { kind: "page:missed" }
  | { kind: "menu:moved"; token: string }
  | { kind: "page:passkey"; operation: "create" | "get"; request: unknown }
  | { kind: "page:passkey-cancel" };

export const COVERED = "covered";

export type FrameRequest =
  | { kind: "menu:init"; token: string }
  | { kind: "menu:pick"; token: string; id: string }
  | { kind: "menu:use"; token: string; password: string }
  | { kind: "menu:close"; token: string; refocus: boolean }
  | { kind: "frame:open-popup"; token: string }
  | { kind: "frame:height"; token: string; height: number }
  | { kind: "prompt:init"; token: string }
  | { kind: "prompt:save"; token: string; title: string; username: string; vault: string }
  | { kind: "prompt:update"; token: string; choice: number | null }
  | { kind: "prompt:as-new"; token: string }
  | { kind: "prompt:undo"; token: string }
  | { kind: "prompt:dismiss"; token: string }
  | { kind: "prompt:active"; token: string }
  | { kind: "prompt:never"; token: string }
  | { kind: "prompt:ask-again"; token: string }
  | { kind: "prompt:open"; token: string }
  | { kind: "prompt:settings"; token: string }
  | { kind: "generate"; token: string; options: GeneratorOptions };

export type SettingsRequest =
  | { kind: "settings:state" }
  | { kind: "settings:set"; settings: Partial<Settings> }
  | { kind: "settings:ask-again"; site: string }
  | { kind: "settings:flush" }
  | { kind: "settings:remove" }
  | { kind: "settings:remove-key" }
  | { kind: "settings:deletion-status" }
  | { kind: "settings:deletion-schedule"; password: string }
  | { kind: "settings:deletion-cancel" };

export type SetupRequest = { kind: "setup:added" };

export type TabMessage =
  | { kind: "fill"; origin: string; doc: string | null; username: string | null; password: string | null; fromMenu: boolean }
  | { kind: "probe" }
  | { kind: "menu:close"; refocus: boolean }
  | { kind: "prompt:show" }
  | { kind: "prompt:close" }
  | { kind: "prompt:reoffer"; token: string }
  | { kind: "prompt:shown"; token: string }
  | { kind: "frame:height"; token: string; height: number };

export const DEFAULT_GENERATOR: GeneratorOptions = {
  kind: "password",
  length: 20,
  uppercase: true,
  digits: true,
  symbols: true,
  words: 5,
  capitalize: false,
  includeDigit: true,
};
