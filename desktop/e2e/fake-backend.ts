import type {
  AccountDeletionStatus,
  ErrorCode,
  OpenObsidianStatus,
  PickedBackup,
  RestoreReview,
  RestoreSummary,
  Status,
  VaultIcon,
  VaultView
} from '../src/api';

type RestoreAnswer<T> = T | { error: ErrorCode };

export const MASTER_PASSWORD = ['lantern', 'quartz', 'meadow', 'otter', '41'].join('-');

export const ACCOUNT_ID = '3f9a1c0e5b7d42a8961e0c4d7fb25a13';

export const SECRET_KEY = 'DEM0-N0TR-EA1K-EYEX-AMP1-E000-0000-0007';

export const FAKE_KIT = { accountId: ACCOUNT_ID, secretKey: SECRET_KEY };

export interface FakeOptions {
  password: string;
  accountId: string;
  secretKey: string;
  exists?: boolean;
  server?: string | null;
  account?: string | null;
  email?: string | null;
  accountName?: string | null;
  vaults?: VaultView[];
  protection?: 'file' | 'secret-service' | 'secret-portal' | 'dpapi' | 'none';
  shortcutResults?: (Partial<OpenObsidianStatus> | 'error')[];
  shortcutError?: string;
  lockWatchResults?: Status['lockWatch'][];
  unlocked?: boolean;
  deviceUnlock?: 'unsupported' | 'off' | 'on';
  missingDeviceKey?: boolean;
  deviceSyncError?: 'unreachable' | 'sync-unavailable';
  slowDevice?: number;
  needsSecretKey?: boolean;
  kitPending?: boolean;
  unsynced?: number | null;
  register?: 'ok' | 'unreachable';
  restoredVaults?: boolean;
  importPreview?: unknown;
  stuckSignOuts?: number;
  holdDiscard?: boolean;
  holdSave?: boolean;
  holdTrash?: boolean;
  exportFails?: boolean;
  backupResults?: ({ saved: string | null } | { error: ErrorCode })[];
  holdBackup?: boolean;
  restore?: {
    pick?: RestoreAnswer<PickedBackup | null>[];
    preview?: RestoreAnswer<RestoreReview>[];
    recount?: RestoreAnswer<RestoreReview>[];
    apply?: RestoreAnswer<RestoreSummary>[];
    hold?: boolean;
  };
  breachPinned?: string;
  breachPolicyUnreadable?: boolean;
  breachLeadsHere?: boolean;
  breachProxy?: 'plan' | 'result';
  slowPlan?: number;
  slowReport?: number;
  readOnlyAfterDismiss?: boolean;
  syncResults?: (
    | { maintenance: string | null; delay?: number }
    | 'sync-unavailable'
    | 'unreachable'
    | 'account-gone'
    | 'synced'
  )[];
  deletion?: {
    dueAt?: number | null;
    blockingOrgs?: string[];
    pending?: AccountDeletionStatus['pending'];
    statusResults?: (AccountDeletionStatus | { error: ErrorCode })[];
    scheduleResults?: (AccountDeletionStatus | { error: ErrorCode })[];
    cancelResults?: (AccountDeletionStatus | { error: ErrorCode })[];
  };
  share?: { attachments?: boolean; delay?: boolean };
  slowQr?: number;
  items?: {
    kind: string;
    title: string;
    fields: { name: string; kind: string; value: string }[];
    otpAccount?: string;
    hotp?: boolean;
  }[];
}

export function installFakeBackend(options: FakeOptions) {
  const recoveryKey = 'DEM0-REC0-VERY-KEY0-N0TR-EA1E-XAMP-1E00-0000-0000-0000-0000-0017';
  const kitCreated = 1_764_633_600;
  const masterPassword = options.password;
  const accountId = options.accountId;
  const key = options.secretKey;
  type Field = { name: string; kind: string; value: string };
  type Item = {
    handle: number;
    vault: string;
    kind: string;
    title: string;
    fields: Field[];
    favourite: boolean;
    trashed: boolean;
    created: number;
    updated: number;
    versions: number;
    otpAccount?: string;
    hotp?: boolean;
  };
  type Fail = { code: string; message?: string };

  const syncResults = [...(options.syncResults ?? [])];
  const backupResults = [...(options.backupResults ?? [])];
  const deletionState: AccountDeletionStatus = {
    dueAt: options.deletion?.dueAt ?? null,
    blockingOrgs: [...(options.deletion?.blockingOrgs ?? [])],
    pending: options.deletion?.pending ?? null,
    resolved: null
  };
  const deletionStatusQueue = [...(options.deletion?.statusResults ?? [])];
  const deletionScheduleQueue = [...(options.deletion?.scheduleResults ?? [])];
  const deletionCancelQueue = [...(options.deletion?.cancelResults ?? [])];
  const restoreAnswer = (answers: unknown[] = []) => {
    if (!unlocked) return fail('locked');
    const next = answers.shift() ?? null;
    return next && typeof next === 'object' && 'error' in next ? fail(String(next.error)) : next;
  };
  const shortcutResults = [...(options.shortcutResults ?? [])];
  let settingsFlow = false;
  const lockWatchResults = [...(options.lockWatchResults ?? [])];
  const concealed = new Set(['hidden', 'totp']);
  const listeners = new Map<string, number[]>();
  let nextCallback = 0;
  let lockGeneration = 0;
  const callbacks = new Map<number, (data: unknown) => void>();
  const calls: { cmd: string; args: Record<string, unknown> }[] = [];
  const items: Item[] = [];
  let deviceUnlock = options.deviceUnlock ?? 'unsupported';
  let deviceKey = deviceUnlock === 'on' && !options.missingDeviceKey;
  let deviceSyncError = options.deviceSyncError;
  let unlocked = options.unlocked ?? false;
  let exists = options.exists ?? true;
  let server = options.server ?? null;
  let email = options.email ?? null;
  let accountName = options.accountName ?? null;
  const vaults: VaultView[] = options.vaults ?? [{ id: 'personal', name: 'Personal', icon: 'home', personal: true }];
  let account = options.account ?? (options.exists === false ? null : accountId);
  let pendingKit: { server: string | null; email: string | null; created: number } | null = options.kitPending
    ? { server: options.server ?? null, email: options.email ?? null, created: kitCreated }
    : null;
  let stuckSignOuts = options.stuckSignOuts ?? 0;
  let next = 1;
  let nextField = 0;
  for (const seed of options.items ?? []) {
    items.push({
      ...seed,
      handle: next++,
      vault: 'personal',
      favourite: false,
      trashed: false,
      created: 1_780_000_000,
      updated: 1_780_000_000,
      versions: 2
    });
  }

  const now = () => Math.floor(Date.now() / 1000);
  const shareLinks = options.share
    ? [null, 'expired', 'revoked', 'used-up'].map((ended, index) => ({
        id: String(index + 1).padStart(32, '0'),
        size: 512,
        passcode: index === 0,
        created: now() - 86400,
        expires: now() + (ended === 'expired' ? -1 : 3600),
        views: ended === 'used-up' ? 1 : 0,
        viewLimit: ended === 'used-up' ? 1 : (null as number | null),
        lastView: ended === 'used-up' ? now() - 60 : (null as number | null),
        ended,
        endedAt: ended ? now() - 1 : (null as number | null)
      }))
    : [];
  const fail = (code: string, message?: string): Promise<never> => Promise.reject({ code, message } as Fail);
  const find = (handle: unknown) => items.find(item => item.handle === handle);
  const host = (item: Item) => {
    const url = item.fields.find(field => field.kind === 'url')?.value;
    try {
      return url ? new URL(url).host : null;
    } catch {
      return null;
    }
  };
  const summary = (item: Item) => ({
    handle: item.handle,
    vault: item.vault,
    kind: item.kind,
    title: item.title,
    sub: item.fields.find(field => field.name === 'username' || field.name === 'email')?.value ?? '',
    host: host(item),
    favourite: item.favourite,
    copyable: item.fields.filter(field => field.value).map(field => field.name),
    tags: [],
    created: item.created,
    updated: item.updated,
    trashed: item.trashed
  });
  let pinned = options.breachPinned ?? null;
  const sourceFor = () =>
    pinned === 'off'
      ? null
      : pinned && pinned !== 'hibp'
        ? pinned.replace(/\/$/, '')
        : 'https://api.pwnedpasswords.com';
  const onThisMachine = (url: string | null) =>
    Boolean(url) && /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/.test(url ?? '');
  let policyFixed = false;
  let policyBroken = false;
  const fake = globalThis as unknown as {
    fixBreachPolicy: () => void;
    breakBreachPolicy: () => void;
    changeBreachSource: (source: string) => void;
    setBreachProxy: (block: FakeOptions['breachProxy']) => void;
  };
  fake.fixBreachPolicy = () => {
    policyFixed = true;
  };
  fake.breakBreachPolicy = () => {
    policyBroken = true;
  };
  fake.changeBreachSource = source => {
    pinned = source;
  };
  fake.setBreachProxy = block => {
    options.breachProxy = block;
  };
  const policyUnreadable = () => policyBroken || (!policyFixed && Boolean(options.breachPolicyUnreadable));
  const refusedSource = () =>
    !policyFixed &&
    Boolean(sourceFor()) &&
    (Boolean(options.breachLeadsHere) || (onThisMachine(sourceFor()) && !onThisMachine(options.server ?? null)));
  const proxyRefused = (checking = false) =>
    Boolean(sourceFor() && options.server && !onThisMachine(options.server) && !refusedSource()) &&
    (options.breachProxy === 'plan' || (checking && options.breachProxy === 'result'));
  let consent: 'pending' | 'on' | 'off' | 'paused' = 'pending';
  let approvedSource: string | null = null;
  let weekly = false;
  let lastBreach: { source: string; lastFinished: number | null; incomplete: boolean } | null = null;
  const readConsent = () => {
    if (consent === 'on' && !policyUnreadable() && approvedSource !== sourceFor()) {
      consent = 'paused';
      weekly = false;
      approvedSource = null;
    }
    return consent;
  };
  type Dismissal = { check: string; password: string };
  const dismissals = new Map<number, Dismissal[]>();
  const fieldIds = new WeakMap<Field, string>();
  const fieldId = (field: Field) => {
    if (!fieldIds.has(field)) fieldIds.set(field, `field-${++nextField}`);
    return fieldIds.get(field) as string;
  };
  const passwordOf = (item: Item) => item.fields.find(field => field.name === 'password')?.value ?? '';
  const audited = () => items.filter(item => !item.trashed && passwordOf(item));
  const isDismissed = (item: Item, check: string) =>
    (dismissals.get(item.handle) ?? []).some(one => one.check === check && one.password === passwordOf(item));
  const sha1 = async (text: string) => {
    const digest = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
    return [...new Uint8Array(digest)]
      .map(byte => byte.toString(16).padStart(2, '0'))
      .join('')
      .toUpperCase();
  };
  const reusedWith = (item: Item) =>
    audited()
      .filter(other => other.handle !== item.handle && passwordOf(other) === passwordOf(item))
      .map(other => other.handle);
  const weakScore = (item: Item) => (passwordOf(item).length >= 16 ? null : passwordOf(item).length >= 12 ? 2 : 1);
  const kept = new Map<string, string>();
  const answeredPrefixes = new Set<string>();
  const breachedNow = async () => {
    const found = new Set<number>();
    for (const [prefix, entries] of await prefixes()) {
      const body = kept.get(prefix);
      if (!body) continue;
      const leaked = new Set(
        body
          .split('\n')
          .map(line => line.trim().split(':'))
          .filter(([suffix, count]) => suffix && Number(count) > 0)
          .map(([suffix]) => suffix.toUpperCase())
      );
      for (const entry of entries) if (leaked.has(entry.suffix)) found.add(entry.handle);
    }
    return found;
  };

  const report = async () => {
    const editable = !options.readOnlyAfterDismiss || dismissals.size === 0;
    const live = await breachedNow();
    const groups = await prefixes();
    for (const prefix of [...answeredPrefixes]) if (!groups.has(prefix)) answeredPrefixes.delete(prefix);
    const unchecked = [...groups.keys()].filter(prefix => !answeredPrefixes.has(prefix)).length;
    const entries = [];
    for (const item of audited()) {
      const findings: { check: string; score: number | null; dismissed: boolean }[] = [];
      if (isDismissed(item, 'breached')) findings.push({ check: 'breached', score: null, dismissed: true });
      if (reusedWith(item).length) {
        findings.push({ check: 'reused', score: null, dismissed: isDismissed(item, 'reused') });
      }
      const score = weakScore(item);
      if (score !== null) findings.push({ check: 'weak', score, dismissed: isDismissed(item, 'weak') });
      if (!findings.length) continue;
      entries.push({
        handle: item.handle,
        vault: item.vault,
        vaultName: 'Personal',
        title: item.title,
        sub: summary(item).sub,
        host: host(item),
        editable,
        findings,
        sharesPasswordWith: reusedWith(item)
      });
    }
    return { checked: audited().length, editable, entries, breached: [...live], unchecked, lastBreach };
  };
  const prefixes = async () => {
    const groups = new Map<string, { handle: number; suffix: string }[]>();
    for (const item of audited()) {
      const hash = await sha1(passwordOf(item));
      const prefix = hash.slice(0, 5);
      const kept = groups.get(prefix) ?? [];
      kept.push({ handle: item.handle, suffix: hash.slice(5) });
      groups.set(prefix, kept);
    }
    return groups;
  };
  const emit = (event: string, payload: unknown = null) => {
    for (const id of listeners.get(event) ?? []) callbacks.get(id)?.({ event, id, payload });
  };

  const commands: Record<string, (args: Record<string, unknown>) => unknown> = {
    status: () => ({
      exists,
      unlocked,
      account,
      email,
      server,
      protection: options.protection ?? 'secret-service',
      deviceUnlock,
      autoLockMinutes: 5,
      lockWatch: lockWatchResults.shift() ?? { sessionLock: 'unknown', suspend: 'unknown' }
    }),
    linux_global_shortcut_admit_settings: () => {
      settingsFlow = true;
    },
    linux_global_shortcut_release_settings: () => {
      settingsFlow = false;
    },
    linux_global_shortcut_status: () => {
      const result = shortcutResults.shift();
      if (result === 'error') return fail('failed', 'internal');
      return {
        actionId: 'open-obsidian',
        actionDescription: 'Open Obsidian',
        session: 'active',
        savedTrigger: null,
        bindAttempted: false,
        settingsFlow,
        parent: 'unknown',
        ...result
      } satisfies OpenObsidianStatus;
    },
    linux_global_shortcut_setup_open_obsidian: () =>
      options.shortcutError ? fail('failed', options.shortcutError) : null,
    linux_global_shortcut_resume_session: () => null,
    create_account: args => {
      exists = true;
      unlocked = true;
      account = accountId;
      pendingKit = {
        server: (args.server as string | null) ?? null,
        email: (args.email as string | null) ?? null,
        created: now()
      };
      return {
        account: accountId,
        secretKey: `S1-${key}`,
        recoveryKey,
        email: pendingKit.email,
        server: pendingKit.server,
        created: pendingKit.created
      };
    },
    pending_kit: () =>
      unlocked && pendingKit
        ? {
            account: accountId,
            secretKey: `S1-${key}`,
            recoveryKey,
            email: pendingKit.email,
            server: pendingKit.server,
            created: pendingKit.created
          }
        : null,
    save_kit: () => true,
    discard_account: async () => {
      if (options.holdDiscard) {
        const proceed = await new Promise<boolean>(resolve => Object.assign(window, { __finishDiscard: resolve }));
        if (!proceed) return fail('failed');
      }
      exists = false;
      unlocked = false;
      account = null;
      pendingKit = null;
      return null;
    },
    confirm_kit: args => {
      if (!pendingKit) return fail('locked');
      if (!args.local && pendingKit.server) {
        if (options.register === 'unreachable') return fail('unreachable', `cannot reach ${pendingKit.server}`);
        server = pendingKit.server;
        email = pendingKit.email;
      }
      pendingKit = null;
      return null;
    },
    connect_server: args => {
      if (args.password !== masterPassword) return fail('wrong-password');
      if (options.restoredVaults && !args.allDevicesUpdated) return fail('restored-vaults-need-updates');
      server = String(args.server);
      email = (args.email as string | null) ?? null;
      return null;
    },
    sign_in: args => {
      const typed = String(args.account ?? '');
      if (!/^[0-9a-f]{32}$/.test(typed)) {
        return fail(
          'invalid',
          'that is not an Account ID; it has 32 characters, 0-9 and a-f, and is on the Account ID line of the recovery kit'
        );
      }
      if (String(args.secretKey ?? '').replace(/^S1-/, '') !== key || typed !== accountId) {
        return fail('bad-secret-key');
      }
      if (args.password !== masterPassword) return fail('refused');
      exists = true;
      unlocked = false;
      account = typed;
      server = String(args.server);
      email = null;
      return null;
    },
    unsynced_changes: () => (unlocked ? (options.unsynced ?? 0) : null),
    sign_out: () => {
      if (!server) return fail('invalid', 'this vault is kept on this device only');
      unlocked = false;
      lockGeneration += 1;
      if (stuckSignOuts-- > 0) return fail('sign-out-unfinished');
      exists = false;
      account = null;
      server = null;
      email = null;
      items.length = 0;
      setTimeout(() => emit('locked'), 50);
      return null;
    },
    import_pick: () => options.importPreview ?? null,
    export_vault: () => (options.exportFails ? fail('file-not-written') : items.length),
    save_backup: async () => {
      if (!unlocked) return fail('locked');
      if (options.holdBackup) {
        await new Promise<void>(resolve => Object.assign(window, { __finishBackup: resolve }));
      }
      const result = backupResults.shift() ?? { saved: 'obsidian-backup-2026-12-20.obsidian' };
      if ('saved' in result) return result.saved;
      if (result.error === 'locked') unlocked = false;
      return fail(result.error);
    },
    restore_pick: () => restoreAnswer(options.restore?.pick),
    restore_preview: () => restoreAnswer(options.restore?.preview),
    restore_recount: () => restoreAnswer(options.restore?.recount),
    restore_cancel: () => (unlocked ? null : fail('locked')),
    restore_apply: async () => {
      const generation = lockGeneration;
      if (options.restore?.hold) {
        await new Promise<void>(resolve => Object.assign(window, { __finishRestore: resolve }));
      }
      return generation === lockGeneration ? restoreAnswer(options.restore?.apply) : fail('locked');
    },
    sync_now: async () => {
      if (!unlocked) return fail('locked');
      if (!server) return null;
      const next = syncResults.shift() ?? 'synced';
      if (typeof next === 'object') {
        if (next.delay) await new Promise(resolve => setTimeout(resolve, next.delay));
        return { state: 'maintenance', banner: next.maintenance, server, items: items.length };
      }
      return next === 'synced' ? { state: 'synced', server, items: items.length } : fail(next);
    },
    account_deletion_status: () => {
      if (!unlocked) return fail('locked');
      if (!server) return null;
      const next = deletionStatusQueue.shift();
      if (next) {
        if ('error' in next) return fail(next.error);
        Object.assign(deletionState, next);
        return { ...deletionState, blockingOrgs: [...deletionState.blockingOrgs] };
      }
      return { ...deletionState, blockingOrgs: [...deletionState.blockingOrgs] };
    },
    schedule_account_deletion: args => {
      if (!unlocked) return fail('locked');
      if (!server) return fail('invalid', 'not linked');
      if (args.password !== masterPassword) return fail('wrong-password');
      const next = deletionScheduleQueue.shift();
      if (next) {
        if ('error' in next) return fail(next.error);
        Object.assign(deletionState, next);
        return { ...deletionState, blockingOrgs: [...deletionState.blockingOrgs] };
      }
      if (deletionState.blockingOrgs.length > 0) {
        return {
          dueAt: null,
          blockingOrgs: [...deletionState.blockingOrgs],
          pending: null,
          resolved: { action: 'schedule', outcome: 'blocked', dueAt: null }
        };
      }
      deletionState.dueAt = now() + 7 * 86_400;
      deletionState.pending = null;
      deletionState.resolved = { action: 'schedule', outcome: 'settled', dueAt: deletionState.dueAt };
      return { ...deletionState, blockingOrgs: [...deletionState.blockingOrgs] };
    },
    cancel_account_deletion: () => {
      if (!unlocked) return fail('locked');
      if (!server) return fail('invalid', 'not linked');
      const next = deletionCancelQueue.shift();
      if (next) {
        if ('error' in next) return fail(next.error);
        Object.assign(deletionState, next);
        return { ...deletionState, blockingOrgs: [...deletionState.blockingOrgs] };
      }
      deletionState.dueAt = null;
      deletionState.pending = null;
      deletionState.resolved = { action: 'cancel', outcome: 'settled', dueAt: null };
      return { ...deletionState, blockingOrgs: [...deletionState.blockingOrgs] };
    },
    open_website: () => null,
    item_history: args => {
      const item = find(args.handle);
      if (!item) return fail('failed', 'item not found');
      return Array.from({ length: item.versions }, (_, index) => {
        const version = item.versions - index;
        return {
          saved: item.created + version,
          created: version === 1,
          title: false,
          fields: version === 1 ? [] : [{ name: 'password', kind: 'hidden', change: 'changed' }]
        };
      });
    },
    unlock_with_device: async () => {
      const generation = lockGeneration;
      if (options.slowDevice) await new Promise(resolve => setTimeout(resolve, options.slowDevice));
      if (generation !== lockGeneration) return fail('locked');
      if (!deviceKey || deviceUnlock !== 'on') return fail('device-unlock-unavailable');
      unlocked = true;
      return null;
    },
    enable_device_unlock: args => {
      if (!unlocked) return fail('locked');
      if (args.password !== masterPassword) return fail('wrong-password');
      deviceUnlock = 'on';
      deviceKey = true;
      return null;
    },
    disable_device_unlock: args => {
      if (!unlocked) return fail('locked');
      if (args.password !== masterPassword) return fail('wrong-password');
      deviceKey = false;
      if (deviceSyncError) {
        const error = deviceSyncError;
        deviceSyncError = undefined;
        return fail(error);
      }
      deviceUnlock = 'off';
      return null;
    },
    unlock: args => {
      if (options.needsSecretKey) {
        if (!args.secretKey) return fail('needs-secret-key');
        if (args.secretKey !== `S1-${key}`) return fail('bad-secret-key');
      }
      if (args.password !== masterPassword) return fail('wrong-password');
      unlocked = true;
      return null;
    },
    lock: () => {
      unlocked = false;
      lockGeneration += 1;
      kept.clear();
      answeredPrefixes.clear();
      emit('locked');
      return null;
    },
    touch: () => null,
    ssh_agent_deny: () => null,
    ssh_agent_approve: args => {
      if (!unlocked) return fail('locked');
      if (args.password !== masterPassword) return fail('wrong-password');
      if (options.needsSecretKey && args.secretKey !== `S1-${key}`) return fail('needs-secret-key');
      return null;
    },
    snapshot: () =>
      unlocked
        ? {
            vaults: vaults.map(vault => ({ ...vault })),
            items: items.map(summary),
            linked: Boolean(server),
            accountName
          }
        : fail('locked'),
    create_vault: args => {
      if (!unlocked) return fail('locked');
      const id = `vault-${vaults.length}`;
      vaults.push({ id, name: String(args.name), icon: args.icon as VaultIcon, personal: true });
      return id;
    },
    edit_vault: args => {
      const vault = unlocked && vaults.find(one => one.id === args.vault);
      if (!vault) return fail(unlocked ? 'invalid' : 'locked');
      vault.name = (args.name as string | null) ?? vault.name;
      vault.icon = (args.icon as VaultIcon | null) ?? vault.icon;
    },
    set_account_name: args => {
      if (!unlocked) return fail('locked');
      if (new TextEncoder().encode(String(args.name)).length > 256) {
        return fail('invalid', 'This name is too long. Use a shorter one.');
      }
      if (/\p{Cf}/u.test(String(args.name))) {
        return fail('invalid', 'use at most 256 bytes and no hidden or control characters');
      }
      accountName = String(args.name) || null;
    },
    share_list: () => (unlocked && server ? shareLinks : fail(unlocked ? 'invalid' : 'locked')),
    share_create: async args => {
      if (!unlocked || !server) return fail(unlocked ? 'invalid' : 'locked');
      const source = args.source as { kind: string; withoutFiles?: boolean };
      const settings = args.settings as { lifetimeSecs: number; viewLimit: number | null; passcode: boolean };
      const hasFiles = source.kind === 'item' && options.share?.attachments;
      if (options.share?.delay) {
        await new Promise<void>(resolve => Object.assign(window, { __finishShare: resolve }));
      }
      const link = {
        id: String(shareLinks.length + 1).padStart(32, '0'),
        size: 640,
        passcode: settings.passcode,
        created: now(),
        expires: now() + settings.lifetimeSecs,
        views: 0,
        viewLimit: settings.viewLimit,
        lastView: null,
        ended: null,
        endedAt: null
      };
      shareLinks.push(link);
      return {
        link,
        url: 'https://vault.example.test/share/synthetic#one-time-url',
        passcode: settings.passcode ? 'synthetic-meadow-quartz' : null,
        leftOut: hasFiles && source.withoutFiles ? ['attachments'] : []
      };
    },
    share_revoke: args => {
      if (!unlocked || !server) return fail(unlocked ? 'invalid' : 'locked');
      const link = shareLinks.find(value => value.id === args.id);
      if (!link) return fail('invalid', 'Link unavailable.');
      link.ended = 'revoked';
      link.endedAt = now();
      return null;
    },
    item_detail: args => {
      const item = find(args.handle);
      if (!item) return fail('failed', 'item not found');
      return {
        ...summary(item),
        versions: item.versions,
        otpAccount: item.trashed ? null : (item.otpAccount ?? null),
        fields: item.fields.map(field => ({
          id: fieldId(field),
          name: field.name,
          kind: field.kind,
          concealed: concealed.has(field.kind),
          value: concealed.has(field.kind) ? null : field.value,
          section: null,
          strength: field.name === 'password' ? (weakScore(item) ?? 4) : null
        }))
      };
    },
    security_report: async () => {
      if (options.slowReport) await new Promise(resolve => setTimeout(resolve, options.slowReport));
      return unlocked ? report() : fail('locked');
    },
    breach_plan: async () => {
      if (!unlocked) return fail('locked');
      if (options.slowPlan) await new Promise(resolve => setTimeout(resolve, options.slowPlan));
      const unknown = policyUnreadable();
      const source = unknown ? null : sourceFor();
      return {
        source,
        pinned: unknown ? null : pinned,
        unknown,
        refused: !unknown && refusedSource(),
        proxyRefused: !unknown && proxyRefused(),
        consent: readConsent(),
        generation: 0,
        weekly,
        passwords: audited().length,
        lookups: source ? (await prefixes()).size : 0
      };
    },
    weekly_breach_check: () => false,
    set_weekly_breach: args => {
      if (!unlocked) return fail('locked');
      if (readConsent() !== 'on' || policyUnreadable() || refusedSource() || args.source !== sourceFor()) {
        return fail('refused');
      }
      weekly = Boolean(args.enabled);
      return commands.breach_plan(args);
    },
    set_breach_consent: args => {
      if (!unlocked) return fail('locked');
      readConsent();
      if (!args.source) {
        weekly = false;
        consent = 'off';
        approvedSource = null;
      } else if (!policyUnreadable() && !refusedSource() && args.source === sourceFor()) {
        consent = 'on';
        approvedSource = String(args.source);
      }
      return commands.breach_plan(args);
    },
    breach_check: async args => {
      if (!unlocked) return fail('locked');
      const breachSource = sourceFor();
      if (refusedSource() || proxyRefused(true)) {
        return {
          source: breachSource,
          pinned,
          lookups: (await prefixes()).size,
          answered: 0,
          finished: false,
          refused: refusedSource(),
          proxyRefused: proxyRefused(true),
          findings: []
        };
      }
      if (policyUnreadable()) return fail('unreachable', 'the server did not answer');
      if (!breachSource) {
        return {
          source: null,
          pinned,
          lookups: 0,
          answered: 0,
          finished: true,
          refused: false,
          proxyRefused: false,
          findings: []
        };
      }
      if (readConsent() !== 'on' || args.source !== breachSource) return fail('refused');
      const generation = lockGeneration;
      const groups = await prefixes();
      const progressId = Number(JSON.stringify(args.progress).slice('"__CHANNEL__:'.length, -1));
      let index = 0;
      const progress = (answered: number) =>
        callbacks.get(progressId)?.({
          index: index++,
          message: { answered, lookups: groups.size }
        });
      const findings: { handle: number; dismissed: boolean }[] = [];
      let answered = 0;
      let finished = true;
      try {
        if (!unlocked || generation !== lockGeneration) return fail('locked');
        progress(0);
        for (const [prefix, entries] of groups) {
          const response = await fetch(`${breachSource}/range/${prefix}`, { headers: { 'add-padding': 'true' } });
          if (!response.ok) {
            finished = false;
            break;
          }
          const body = await response.text();
          if (!body.split('\n').every(line => !line.trim() || /^[0-9A-F]{35}:\d+$/i.test(line.trim()))) {
            finished = false;
            continue;
          }
          if (!unlocked || generation !== lockGeneration) return fail('locked');
          answered += 1;
          progress(answered);
          answeredPrefixes.add(prefix);
          kept.delete(prefix);
          const leaked = new Map(
            body
              .split('\n')
              .map(line => line.trim().split(':'))
              .filter(([suffix, count]) => suffix && Number(count) > 0)
              .map(([suffix]) => [suffix.toUpperCase(), true])
          );
          for (const entry of entries) {
            if (!leaked.has(entry.suffix)) continue;
            kept.set(prefix, body);
            const item = find(entry.handle) as Item;
            findings.push({ handle: entry.handle, dismissed: isDismissed(item, 'breached') });
          }
        }
        if (!unlocked || generation !== lockGeneration) return fail('locked');
        lastBreach = {
          source: breachSource,
          lastFinished: finished ? Math.floor(Date.now() / 1000) : (lastBreach?.lastFinished ?? null),
          incomplete: !finished
        };
        return {
          source: breachSource,
          pinned,
          lookups: groups.size,
          answered,
          finished,
          refused: false,
          proxyRefused: false,
          findings
        };
      } finally {
        callbacks.get(progressId)?.({ index, end: true });
      }
    },
    dismiss_finding: args => {
      const item = find(args.handle);
      if (!item) return fail('failed', 'item not found');
      const kept = (dismissals.get(item.handle) ?? []).filter(one => one.check !== args.check);
      kept.push({ check: String(args.check), password: passwordOf(item) });
      dismissals.set(item.handle, kept);
      return null;
    },
    show_finding: args => {
      const item = find(args.handle);
      if (!item) return fail('failed', 'item not found');
      dismissals.set(
        item.handle,
        (dismissals.get(item.handle) ?? []).filter(one => one.check !== args.check)
      );
      return null;
    },
    reveal: args =>
      find(args.handle)?.fields.find(field => [field.name, fieldId(field)].includes(String(args.field)))?.value ??
      fail('failed'),
    copy_field: () => 30,
    copy_text: () => 30,
    totp: () => ({ code: '123456', remaining: 20, period: 30 }),
    otp_setup_qr: async args => {
      const item = find(args.handle);
      if (!unlocked) return fail('locked');
      if (item?.otpAccount === undefined || item.trashed) return fail('invalid');
      if (options.slowQr) await new Promise(resolve => setTimeout(resolve, options.slowQr));
      return {
        width: 21,
        modules: Array.from({ length: 441 }, (_, index) => index % 3 === 0),
        hotp: Boolean(item.hotp)
      };
    },
    generate: () => ({ value: 'Tidal-Gravel-Orbit-52', score: 4 }),
    strength: args => {
      const length = String(args.password ?? '').length;
      return { score: length >= 16 ? 4 : 1, tooShort: length < 12, meetsPolicy: length >= 16 };
    },
    save_item: async args => {
      if (options.holdSave) {
        const proceed = await new Promise<boolean>(resolve => Object.assign(window, { __finishSave: resolve }));
        if (!proceed) return fail('failed', 'Obsidian could not finish that. Try again.');
      }
      const input = args.item as {
        handle: number | null;
        vault: string;
        kind: string;
        title: string;
        fields: { name: string; kind: string; value: string | null; origin?: string; added?: boolean }[];
        opened?: { title: string; fields: { id: string; name: string }[] } | null;
      };
      if (!vaults.some(vault => vault.id === input.vault)) {
        return fail('failed', 'Obsidian could not finish that. Try again.');
      }
      const previous = input.handle === null ? undefined : find(input.handle);
      const fields = input.fields
        .map(field => ({
          name: field.name,
          kind: field.kind,
          value: field.value ?? previous?.fields.find(old => fieldId(old) === field.origin)?.value ?? ''
        }))
        .filter(field => field.value !== '');
      for (const old of previous?.fields ?? []) {
        if (input.opened && !input.opened.fields.some(field => field.id === fieldId(old))) fields.push(old);
      }
      if (previous) {
        Object.assign(previous, {
          vault: input.vault,
          title: input.opened && input.opened.title === input.title ? previous.title : input.title,
          fields,
          updated: now(),
          versions: previous.versions + 1
        });
        return previous.handle;
      }
      const item: Item = {
        handle: next++,
        vault: input.vault,
        kind: input.kind,
        title: input.title,
        fields,
        favourite: false,
        trashed: false,
        created: now(),
        updated: now(),
        versions: 1
      };
      items.push(item);
      return item.handle;
    },
    set_favourite: args => {
      const item = find(args.handle);
      if (item) item.favourite = Boolean(args.favourite);
      return null;
    },
    trash_items: async args => {
      if (options.holdTrash) await new Promise(resolve => Object.assign(window, { __finishTrash: resolve }));
      for (const handle of args.handles as number[]) {
        const item = find(handle);
        if (item) item.trashed = true;
      }
      return null;
    },
    'plugin:event|listen': args => {
      const event = String(args.event);
      listeners.set(event, [...(listeners.get(event) ?? []), args.handler as number]);
      return args.handler;
    },
    'plugin:event|unlisten': () => null
  };

  const internals = {
    invoke: async (cmd: string, args: Record<string, unknown> = {}) => {
      calls.push({ cmd, args });
      const command = commands[cmd];
      return command ? command(args) : fail('failed', `${cmd} is not in the fake backend`);
    },
    transformCallback: (callback: (data: unknown) => void, once = false) => {
      const id = ++nextCallback;
      callbacks.set(id, data => {
        if (once) callbacks.delete(id);
        callback?.(data);
      });
      return id;
    },
    unregisterCallback: (id: number) => callbacks.delete(id),
    convertFileSrc: (path: string) => path
  };

  Object.assign(window, {
    __TAURI_INTERNALS__: internals,
    __TAURI_EVENT_PLUGIN_INTERNALS__: { unregisterListener: () => undefined },
    __fakeCalls: calls,
    __fakeEmit: emit,
    __fakeDropVault: (id: string) =>
      vaults.splice(
        vaults.findIndex(vault => vault.id === id),
        1
      ),
    print: () => calls.push({ cmd: 'window.print', args: {} })
  });
}
