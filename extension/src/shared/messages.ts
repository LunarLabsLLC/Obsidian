export type CopyField = "username" | "password" | "totp";

export interface Candidate {
  id: string;
  vault: string;
  title: string;
  username: string | null;
  url: string | null;
  host: string | null;
  fills: boolean;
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

export interface PendingSummary {
  host: string;
  secondsLeft: number;
}

export interface PopupState {
  hasVault: boolean;
  unlocked: boolean;
  pending: PendingSummary | null;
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

export type PromptState = "save" | "update" | "saved" | "updated" | "locked" | "expired";

export interface PromptView {
  state: PromptState;
  host: string;
  url: string;
  username: string;
  password: string;
  title: string;
  vaults: VaultInfo[];
  item: { title: string; username: string | null } | null;
  secondsLeft: number;
}

export type PopupRequest =
  | { kind: "popup:state" }
  | { kind: "popup:unlock"; password: string }
  | { kind: "popup:lock" }
  | { kind: "popup:list"; query: string; vault: string | null }
  | { kind: "popup:detail"; id: string; vault: string }
  | { kind: "popup:reveal"; id: string; vault: string; field: string }
  | { kind: "popup:totp"; id: string; vault: string }
  | { kind: "popup:copied" }
  | { kind: "popup:fill"; id: string; vault: string }
  | { kind: "generate"; options: GeneratorOptions };

export type PageRequest =
  | { kind: "page:hello" }
  | { kind: "page:menu"; newPassword: boolean }
  | { kind: "page:submitted"; username: string; password: string };

export type FrameRequest =
  | { kind: "menu:init"; token: string }
  | { kind: "menu:pick"; token: string; id: string }
  | { kind: "menu:use"; token: string; password: string }
  | { kind: "menu:close"; token: string; refocus: boolean }
  | { kind: "frame:open-popup" }
  | { kind: "prompt:init"; token: string }
  | { kind: "prompt:save"; token: string; title: string; vault: string }
  | { kind: "prompt:update"; token: string }
  | { kind: "prompt:undo"; token: string }
  | { kind: "prompt:dismiss"; token: string }
  | { kind: "generate"; options: GeneratorOptions };

export type TabMessage =
  | { kind: "fill"; origin: string; username: string | null; password: string | null; fromMenu: boolean }
  | { kind: "menu:close"; refocus: boolean }
  | { kind: "prompt:show"; token: string }
  | { kind: "prompt:close" };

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
