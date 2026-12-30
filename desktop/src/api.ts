import { Channel, invoke } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

export type ErrorCode =
  | 'locked'
  | 'no-vault'
  | 'wrong-password'
  | 'needs-secret-key'
  | 'bad-secret-key'
  | 'refused'
  | 'sign-out-unfinished'
  | 'device-unlock-unavailable'
  | 'device-unlock-unsupported'
  | 'file-not-written'
  | 'recovery-key-unconfirmed'
  | 'recovery-key-unconfirmed-elsewhere'
  | 'no-recovery-key'
  | 'unreachable'
  | 'sync-unavailable'
  | 'account-gone'
  | 'account-blocked'
  | 'invalid'
  | 'recovery-key-mistyped'
  | 'backup-unopened'
  | 'backup-newer'
  | 'vault-limit'
  | 'restore-outdated'
  | 'restore-ended'
  | 'linked-restore-unavailable'
  | 'restored-vaults-need-updates'
  | 'failed';

export interface AppError {
  code: ErrorCode;
  message?: string;
}

export interface SshApprovalSummary {
  requestId: string;
  keyName: string;
  fingerprint: string;
  requesterLabel: string;
  deadlineMs: number;
}

export interface OpenObsidianStatus {
  actionId: string;
  actionDescription: string;
  session: 'starting' | 'active' | 'ended';
  savedTrigger: string | null;
  bindAttempted: boolean;
  settingsFlow: boolean;
  parent: 'unknown' | 'missingWindow';
}

export interface Status {
  exists: boolean;
  unlocked: boolean;
  account: string | null;
  email: string | null;
  server: string | null;
  protection: 'file' | 'secret-service' | 'secret-portal' | 'dpapi' | 'none';
  deviceUnlock: 'unsupported' | 'off' | 'on';
  autoLockMinutes: number;
  lockWatch: { sessionLock: LockWatchRegistration; suspend: LockWatchRegistration };
}

export type LockWatchRegistration = 'unknown' | 'registered' | 'unavailable' | 'unregistered';

export function serverHost(server: string) {
  try {
    return new URL(server).host;
  } catch {
    return server;
  }
}

export function accountName(status: Status) {
  return status.email ?? (status.server ? serverHost(status.server) : null);
}

export function groupAccountId(account: string) {
  return account.replace(/(.{4})(?=.)/g, '$1 ').split(' ');
}

export function formatAccountId(value: string) {
  return value
    .toLowerCase()
    .replace(/[^0-9a-f]/g, '')
    .slice(0, 32)
    .replace(/(.{4})(?=.)/g, '$1 ');
}

export interface Kit {
  account: string;
  secretKey: string;
  recoveryKey: string;
  email: string | null;
  server: string | null;
  created: number | null;
}

export type VaultIcon = 'home' | 'briefcase' | 'people' | 'server' | 'plane' | 'vault';

export interface VaultView {
  id: string;
  name: string;
  icon: VaultIcon;
  personal: boolean;
}

export interface ItemSummary {
  handle: number;
  vault: string;
  kind: string;
  title: string;
  sub: string;
  host: string | null;
  favourite: boolean;
  copyable: string[];
  tags: string[];
  created: number;
  updated: number;
  trashed: boolean;
}

export interface Snapshot {
  vaults: VaultView[];
  items: ItemSummary[];
  linked: boolean;
  accountName: string | null;
}

export interface FieldView {
  id: string;
  name: string;
  kind: string;
  concealed: boolean;
  value: string | null;
  section: string | null;
  strength: number | null;
}

export interface FieldChange {
  name: string;
  kind: string;
  change: 'added' | 'changed' | 'removed';
}

export interface Version {
  saved: number | null;
  created: boolean;
  title: boolean;
  fields: FieldChange[];
}

export interface Detail extends ItemSummary {
  otpAccount: string | null;
  fields: FieldView[];
  versions: number;
}

export type ShareSource =
  | { kind: 'item'; handle: number; withOneTimeCode: boolean; withoutFiles: boolean }
  | { kind: 'text'; title: string | null; text: string };

export interface ShareSettings {
  lifetimeSecs: number;
  viewLimit: number | null;
  passcode: boolean;
}

export interface ShareMetadata {
  id: string;
  size: number;
  passcode: boolean;
  created: number;
  expires: number;
  views: number;
  viewLimit: number | null;
  lastView: number | null;
  ended: 'expired' | 'revoked' | 'used-up' | null;
  endedAt: number | null;
}

export interface ShareCreated {
  link: ShareMetadata;
  url: string;
  passcode: string | null;
  leftOut: ('one-time-code' | 'card-pin' | 'other' | 'attachments')[];
}

export interface Code {
  code: string;
  remaining: number;
  period: number;
}

export interface FieldInput {
  name: string;
  kind: string;
  value: string | null;
  origin?: string;
  added?: boolean;
}

export interface ItemInput {
  handle: number | null;
  vault: string;
  kind: string;
  title: string;
  fields: FieldInput[];
  opened?: Opened | null;
}

export interface Opened {
  title: string;
  fields: { id: string; name: string }[];
}

export type GeneratorOptions =
  | { kind: 'password'; length: number; upper: boolean; digits: boolean; symbols: boolean }
  | { kind: 'passphrase'; words: number; capitalise: boolean; number: boolean };

export interface Generated {
  value: string;
  score: number;
}

export interface Strength {
  score: number;
  tooShort: boolean;
  meetsPolicy: boolean;
}

export interface Scored {
  title: string;
  fields: { name: string; value: string }[];
}

export const SCORED_FIELDS = ['username', 'email'];

export type SecurityCheck = 'breached' | 'reused' | 'weak';

export interface FindingView {
  check: SecurityCheck;
  score: number | null;
  dismissed: boolean;
}

export interface SecurityEntry {
  handle: number;
  vault: string;
  vaultName: string;
  title: string;
  sub: string;
  host: string | null;
  editable: boolean;
  findings: FindingView[];
  sharesPasswordWith: number[];
}

export interface BreachRunStatus {
  source: string;
  lastFinished: number | null;
  incomplete: boolean;
}

export interface SecurityReport {
  checked: number;
  editable: boolean;
  entries: SecurityEntry[];
  breached: number[];
  unchecked: number;
  lastBreach: BreachRunStatus | null;
}

export interface BreachPlan {
  generation: number;
  consent: 'pending' | 'on' | 'off' | 'paused';
  source: string | null;
  pinned: string | null;
  unknown: boolean;
  refused: boolean;
  proxyRefused: boolean;
  passwords: number;
  lookups: number;
  weekly: boolean;
}

export interface BreachProgress {
  answered: number;
  lookups: number;
}

export interface BreachResult {
  source: string | null;
  pinned: string | null;
  lookups: number;
  answered: number;
  finished: boolean;
  refused: boolean;
  proxyRefused: boolean;
  findings: { handle: number; dismissed: boolean }[];
}

export type SyncResult = {
  server: string;
  items: number;
} & ({ state: 'synced' } | { state: 'maintenance'; banner: string | null });

export type AccountDeletionAction = 'schedule' | 'cancel';

export interface PendingDeletionOperation {
  id: string;
  action: AccountDeletionAction;
  expiresAt: number | null;
  legacyUnknown: boolean;
}

export interface DeletionResolution {
  action: AccountDeletionAction;
  outcome: string;
  dueAt: number | null;
}

export interface AccountDeletionStatus {
  dueAt: number | null;
  blockingOrgs: string[];
  pending: PendingDeletionOperation | null;
  resolved: DeletionResolution | null;
}

export interface RecoveryClaim {
  id: string;
  startedAt: number;
  readyAt: number;
}

export interface EmergencyRequest {
  grant: string;
  requestedAt: number;
  releaseAt: number;
}

export interface ImportPreview {
  file: string;
  format: string | null;
  needsPassword: boolean;
  kinds: { kind: string; count: number; withCode: number }[];
  total: number;
  duplicates: number;
  skipped: { title: string | null; reason: string }[];
  ignoredColumns: string[];
  warnings: number;
}

export interface PickedBackup {
  ticket: string;
  file: string;
  size: number;
}

export interface RestoreSummary {
  vaultsCreated: number;
  foldersCreated: number;
  added: number;
  addedInTrash: number;
  duplicates: number;
  destinations: { vault: string; name: string; added: number; duplicates: number }[];
}

export interface RestoreReview {
  created: number;
  addsVaultsToServer: boolean;
  summary: RestoreSummary;
}

export function isAppError(value: unknown): value is AppError {
  return typeof value === 'object' && value !== null && 'code' in value;
}

export function errorCode(value: unknown): ErrorCode {
  return isAppError(value) ? value.code : 'failed';
}

export const ACCOUNT_BLOCKED_TEXT =
  'This account is blocked on the server. What is already on this device stays available to view and export.';

export function errorText(value: unknown): string {
  if (!isAppError(value)) return String(value);
  if (value.code === 'account-blocked') return ACCOUNT_BLOCKED_TEXT;
  const text = value.message ?? '';
  return text ? text[0].toUpperCase() + text.slice(1) + (/[.!?]$/.test(text) ? '' : '.') : 'Something went wrong.';
}

export const api = {
  status: () => invoke<Status>('status'),
  admitShortcutSettings: () => invoke<void>('linux_global_shortcut_admit_settings'),
  releaseShortcutSettings: () => invoke<void>('linux_global_shortcut_release_settings'),
  shortcutStatus: () => invoke<OpenObsidianStatus>('linux_global_shortcut_status'),
  setupOpenObsidian: () => invoke<void>('linux_global_shortcut_setup_open_obsidian'),
  resumeShortcutSession: () => invoke<void>('linux_global_shortcut_resume_session'),
  createAccount: (password: string, server: string | null, email: string | null) =>
    invoke<Kit>('create_account', { password, server, email }),
  pendingKit: () => invoke<Kit | null>('pending_kit'),
  confirmKit: (local = false) => invoke<void>('confirm_kit', { local }),
  discardAccount: () => invoke<void>('discard_account'),
  connectServer: (server: string, email: string | null, allDevicesUpdated: boolean, password: string) =>
    invoke<void>('connect_server', { server, email, allDevicesUpdated, password }),
  signOut: () => invoke<void>('sign_out'),
  unsyncedChanges: () => invoke<number | null>('unsynced_changes'),
  saveKit: () => invoke<boolean>('save_kit'),
  unlock: (password: string, secretKey: string | null) => invoke<void>('unlock', { password, secretKey }),
  unlockWithDevice: () => invoke<void>('unlock_with_device'),
  enableDeviceUnlock: (password: string) => invoke<void>('enable_device_unlock', { password }),
  disableDeviceUnlock: (password: string) => invoke<void>('disable_device_unlock', { password }),
  lock: () => invoke<void>('lock'),
  touch: () => invoke<void>('touch'),
  snapshot: () => invoke<Snapshot>('snapshot'),
  detail: (handle: number) => invoke<Detail>('item_detail', { handle }),
  shareCreate: (source: ShareSource, settings: ShareSettings) =>
    invoke<ShareCreated>('share_create', { source, settings }),
  shareList: () => invoke<ShareMetadata[]>('share_list'),
  shareRevoke: (id: string) => invoke<void>('share_revoke', { id }),
  history: (handle: number) => invoke<Version[]>('item_history', { handle }),
  openWebsite: (handle: number, field: string | null = null) => invoke<void>('open_website', { handle, field }),
  reveal: (handle: number, field: string) => invoke<string>('reveal', { handle, field }),
  copy: (handle: number, field: string) => invoke<number>('copy_field', { handle, field }),
  copyText: (text: string) => invoke<number>('copy_text', { text }),
  totp: (handle: number) => invoke<Code>('totp', { handle }),
  otpSetupQr: (handle: number) =>
    invoke<{ width: number; modules: boolean[]; hotp: boolean }>('otp_setup_qr', { handle }),
  saveItem: (item: ItemInput) => invoke<number>('save_item', { item }),
  trash: (handles: number[]) => invoke<void>('trash_items', { handles }),
  restore: (handle: number) => invoke<void>('restore_item', { handle }),
  deleteForever: (handle: number) => invoke<void>('delete_forever', { handle }),
  setFavourite: (handle: number, favourite: boolean) => invoke<void>('set_favourite', { handle, favourite }),
  createVault: (name: string, icon: VaultIcon) => invoke<string>('create_vault', { name, icon }),
  editVault: (vault: string, name: string | null, icon: VaultIcon | null) =>
    invoke<void>('edit_vault', { vault, name, icon }),
  setAccountName: (name: string) => invoke<void>('set_account_name', { name }),
  generate: (options: GeneratorOptions) => invoke<Generated>('generate', { options }),
  strength: (password: string, item: Scored | null = null) => invoke<Strength>('strength', { password, item }),
  securityReport: () => invoke<SecurityReport>('security_report'),
  breachPlan: () => invoke<BreachPlan>('breach_plan'),
  weeklyBreachCheck: () => invoke<boolean>('weekly_breach_check'),
  setWeeklyBreach: (source: string, generation: number, enabled: boolean) =>
    invoke<BreachPlan>('set_weekly_breach', { source, generation, enabled }),
  breachCheck: (source: string, generation: number, onProgress: (counts: BreachProgress) => void) => {
    const progress = new Channel(onProgress);
    return invoke<BreachResult>('breach_check', { source, generation, progress }).finally(() => {
      progress.onmessage = () => {};
    });
  },
  setBreachConsent: (source: string | null, generation: number) =>
    invoke<BreachPlan>('set_breach_consent', { source, generation }),
  dismissFinding: (handle: number, check: SecurityCheck) => invoke<void>('dismiss_finding', { handle, check }),
  showFinding: (handle: number, check: SecurityCheck) => invoke<void>('show_finding', { handle, check }),
  signIn: (server: string, account: string, password: string, secretKey: string) =>
    invoke<void>('sign_in', { server, account, password, secretKey }),
  syncNow: () => invoke<SyncResult | null>('sync_now'),
  accountDeletionStatus: () => invoke<AccountDeletionStatus | null>('account_deletion_status'),
  scheduleAccountDeletion: (password: string) =>
    invoke<AccountDeletionStatus>('schedule_account_deletion', { password }),
  cancelAccountDeletion: () => invoke<AccountDeletionStatus>('cancel_account_deletion'),
  restorePick: () => invoke<PickedBackup | null>('restore_pick'),
  restorePreview: (ticket: string, recoveryKey: string) =>
    invoke<RestoreReview>('restore_preview', { ticket, recoveryKey }),
  restoreRecount: (ticket: string) => invoke<RestoreReview>('restore_recount', { ticket }),
  restoreCancel: (ticket: string) => invoke<void>('restore_cancel', { ticket }),
  restoreApply: (ticket: string) => invoke<RestoreSummary>('restore_apply', { ticket }),
  recoveryClaims: () => invoke<RecoveryClaim[]>('recovery_claims'),
  cancelRecovery: (id: string) => invoke<void>('cancel_recovery', { id }),
  emergencyRequests: () => invoke<EmergencyRequest[]>('emergency_requests'),
  denyEmergencyRequest: (grant: string) => invoke<void>('deny_emergency_request', { grant }),
  importPick: (password: string | null = null) => invoke<ImportPreview | null>('import_pick', { password }),
  importApply: (vault: string) => invoke<number>('import_apply', { vault }),
  exportVault: (password: string) => invoke<number | null>('export_vault', { password }),
  saveBackup: () => invoke<string | null>('save_backup'),
  setAutoLock: (minutes: number) => invoke<void>('set_auto_lock', { minutes }),
  onSshApproval: (handler: (request: SshApprovalSummary) => void) =>
    listen<SshApprovalSummary>('ssh-approval-requested', event => handler(event.payload)),
  approveSsh: (requestId: string, password: string, secretKey: string | null) =>
    invoke<void>('ssh_agent_approve', { requestId, password, secretKey }),
  denySsh: (requestId: string) => invoke<void>('ssh_agent_deny', { requestId }),
  onLocked: (handler: () => void) => listen('locked', handler),
  onWindowBlur: (handler: () => void) => listen('tauri://blur', handler, { target: { kind: 'Window', label: 'main' } })
};
