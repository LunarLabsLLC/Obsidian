import {
  type KeyboardEvent,
  type MouseEvent,
  type ReactNode,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState
} from 'react';
import {
  ACCOUNT_BLOCKED_TEXT,
  type AccountDeletionStatus,
  accountName,
  api,
  type Detail,
  errorCode,
  errorText,
  type ItemSummary,
  type SecurityReport,
  type Snapshot,
  serverHost,
  type Status as VaultStatus,
  type VaultView
} from '../api';
import { ImportFlow } from '../flows/Import';
import { RestoreBackup } from '../flows/RestoreBackup';
import { confirmSignOut } from '../flows/SignOut';
import {
  type Anchor,
  announce,
  closeOverlays,
  type MenuEntry,
  openDialog,
  openMenu,
  openPopover
} from '../kit/overlay';
import { useSplitter } from '../kit/splitter';
import { Icon, Tile } from '../kit/visual';
import { byItem, findingsOf, subjects } from '../security/model';
import { SecurityCenter } from '../security/SecurityCenter';
import { SharedLinks } from '../share/SharedLinks';
import { canShare, shareSheet } from '../share/ShareSheet';
import { connectServer } from './ConnectServer';
import { AccountDeletionBanner } from './DeleteAccount';
import { DetailView, showHistory } from './Detail';
import { type FormMode, ItemForm } from './ItemForm';
import { initials, matches, onWindows, recency, TYPES, typeOf, userLabel } from './model';
import { Row } from './Row';
import { receiveBackupOutcome } from './SaveBackup';
import { Settings, type SettingsTab } from './Settings';
import { SetupQr } from './SetupQr';
import { SshApprovals } from './SshApprovals';
import { TypePicker } from './TypePicker';
import { VaultForm } from './VaultForm';
import { VaultTile, vaultIcon } from './VaultTile';

type Scope =
  | { kind: 'all' }
  | { kind: 'favourites' }
  | { kind: 'trash' }
  | { kind: 'vault'; id: string }
  | { kind: 'codes' }
  | { kind: 'tag'; id: string };

type View = { kind: 'item' } | { kind: 'form'; mode: FormMode } | { kind: 'bulk' };
type Page =
  | null
  | { kind: 'security' }
  | { kind: 'shared' }
  | { kind: 'settings'; tab: SettingsTab }
  | { kind: 'import'; back: Page }
  | { kind: 'restore'; back: Page };
type Sync = 'local' | 'syncing' | 'synced' | 'maintenance' | 'offline' | 'unavailable' | 'account-gone' | 'failed';
type Sort = 'recent' | 'title' | 'created';

const SORTS: [Sort, string][] = [
  ['recent', 'Recently modified'],
  ['title', 'Title'],
  ['created', 'Date created']
];
const WIDTHS = { sidebar: [200, 320, 248], list: [320, 480, 416] };
const SYNC_LABEL: Record<Sync, string> = {
  local: 'This device only',
  syncing: 'Syncing',
  synced: 'Synced',
  maintenance: 'Maintenance',
  offline: 'Offline',
  unavailable: 'Server unavailable',
  'account-gone': 'Account deleted',
  failed: 'Not synced'
};
const MOD = 'Ctrl+';
const MAINTENANCE_DETAIL = 'You can still receive updates. Changes you make stay on this device until they can sync.';

const NOT_KEPT = 'Obsidian could not save your Secret Key this time.';

const same = (a: Scope, b: Scope) => a.kind === b.kind && ('id' in a ? a.id : '') === ('id' in b ? b.id : '');
const plural = (count: number, one: string) => `${count} ${count === 1 ? one : `${one}s`}`;

function inScope(item: ItemSummary, scope: Scope) {
  if (scope.kind === 'trash') return item.trashed;
  if (item.trashed) return false;
  return (
    scope.kind === 'all' ||
    (scope.kind === 'favourites' && item.favourite) ||
    (scope.kind === 'vault' && item.vault === scope.id) ||
    (scope.kind === 'codes' && item.copyable.includes('totp')) ||
    (scope.kind === 'tag' && item.tags.includes(scope.id))
  );
}

export function Vault({
  status,
  onStatus,
  onLock,
  onSignedOut,
  onSignOutStuck
}: {
  status: VaultStatus;
  onStatus: () => void;
  onLock: () => void;
  onSignedOut: () => void;
  onSignOutStuck: () => void;
}) {
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null);
  const [lastReport, setLastReport] = useState<SecurityReport | null>(null);
  const [reportPending, setReportPending] = useState(false);
  const [reportFailure, setReportFailure] = useState('');
  const report = reportPending || reportFailure ? null : lastReport;
  const reportRequest = useRef(0);
  const mounted = useRef(false);
  const [scope, setScope] = useState<Scope>({ kind: 'all' });
  const [query, setQuery] = useState('');
  const [typeFilter, setTypeFilter] = useState<string | null>(null);
  const [sort, setSort] = useState<Sort>('recent');
  const [active, setActive] = useState<number | null>(null);
  const [cursor, setCursor] = useState<number | null>(null);
  const [checked, setChecked] = useState<Set<number>>(new Set());
  const [view, setView] = useState<View>({ kind: 'item' });
  const [page, setPage] = useState<Page>(null);
  const [securityOpened, setSecurityOpened] = useState(false);
  const [detail, setDetail] = useState<Detail | null>(null);
  const [qr, setQr] = useState<{ handle: number; updated: number; origin: HTMLElement } | null>(null);
  const [collapsed, setCollapsed] = useState(false);
  const [layout, setLayout] = useState<'wide' | 'medium' | 'narrow'>('wide');
  const [showItem, setShowItem] = useState(false);
  const [sync, setSync] = useState<Sync>('local');
  const [signingOut, setSigningOut] = useState(false);
  const [maintenanceBanner, setMaintenanceBanner] = useState<string | null>(null);
  const [deletion, setDeletion] = useState<AccountDeletionStatus | null>(null);
  const [deletionDismissed, setDeletionDismissed] = useState(false);
  const [deletionBusy, setDeletionBusy] = useState(false);
  const [accountGone, setAccountGone] = useState(false);
  const syncScope = useRef<{ latest: number } | null>(null);
  const [flash, setFlash] = useState<{ handle: number; text: string } | null>(null);
  const [failure, setFailure] = useState('');
  const keyReminder =
    status.deviceUnlock === 'on'
      ? 'Keep your recovery kit handy. You may need the key to unlock with your master password.'
      : 'Keep your recovery kit handy. You may need the key again to unlock.';
  const [notKept, setNotKept] = useState(status.protection === 'none');
  const dirty = useRef(false);
  const restoring = useRef(false);
  const saving = useRef(false);
  const shareDialog = useRef<(() => void) | undefined>(undefined);
  const root = useRef<HTMLDivElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const listEl = useRef<HTMLDivElement>(null);
  const detailEl = useRef<HTMLElement>(null);
  const newButton = useRef<HTMLButtonElement>(null);
  const sidebarSplit = useRef<HTMLDivElement>(null);
  const pageEl = useRef<HTMLElement>(null);
  const securityScroll = useRef(0);
  const listSplit = useRef<HTMLDivElement>(null);
  const syncTimer = useRef<ReturnType<typeof setTimeout>>(undefined);

  const items = snapshot?.items ?? [];
  const vaults = snapshot?.vaults ?? [];
  const linked = Boolean(status.server && snapshot?.linked && !signingOut && !accountGone);
  const rail = collapsed || layout !== 'wide';

  useLayoutEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      reportRequest.current += 1;
    };
  }, []);

  const refreshReport = useCallback(async () => {
    if (!mounted.current) return;
    const request = ++reportRequest.current;
    setReportPending(true);
    setReportFailure('');
    try {
      const next = await api.securityReport();
      if (request === reportRequest.current) setLastReport(next);
    } catch (error) {
      if (request !== reportRequest.current) return;
      if (errorCode(error) === 'locked') onLock();
      else setReportFailure(errorText(error));
    } finally {
      if (request === reportRequest.current) setReportPending(false);
    }
  }, [onLock]);

  useEffect(() => {
    if (snapshot) void refreshReport();
  }, [snapshot, refreshReport]);

  useEffect(() => {
    let running = false;
    let stopped = false;
    const check = async () => {
      if (running) return;
      running = true;
      try {
        if ((await api.weeklyBreachCheck()) && !stopped) await refreshReport();
      } catch (error) {
        if (!stopped && errorCode(error) === 'locked') onLock();
      } finally {
        running = false;
      }
    };
    const wake = () => void check();
    const initial = setTimeout(wake, 0);
    const timer = setInterval(wake, 60_000);
    addEventListener('focus', wake);
    document.addEventListener('visibilitychange', wake);
    return () => {
      stopped = true;
      clearTimeout(initial);
      clearInterval(timer);
      removeEventListener('focus', wake);
      document.removeEventListener('visibilitychange', wake);
    };
  }, [refreshReport, onLock]);

  const found = useMemo(
    () => subjects(snapshot?.items.filter(item => !item.trashed) ?? [], snapshot?.vaults ?? []),
    [snapshot]
  );
  const findings = useMemo(
    () =>
      report ? findingsOf(report.entries, found, report.breached, report.editable) : { active: [], dismissed: [] },
    [report, found]
  );
  const findingsByItem = useMemo(
    () => new Map(byItem(findings.active).map(group => [group[0].subject.handle, group])),
    [findings]
  );

  useLayoutEffect(() => () => shareDialog.current?.(), []);

  const openShare = (item?: ItemSummary, onCreated?: () => void) => {
    shareDialog.current?.();
    shareDialog.current = shareSheet(items, onLock, item, onCreated);
  };

  const reload = useCallback(
    async (isCurrent?: () => boolean) => {
      try {
        const next = await api.snapshot();
        if (isCurrent && !isCurrent()) return;
        reportRequest.current += 1;
        setReportPending(true);
        setSnapshot(next);
      } catch (error) {
        if (isCurrent && !isCurrent()) return;
        if (errorCode(error) === 'locked') onLock();
        else setFailure(errorText(error));
      }
    },
    [onLock]
  );

  const markAccountGone = useCallback(() => {
    syncScope.current = null;
    clearTimeout(syncTimer.current);
    setAccountGone(true);
    setDeletion(null);
    setMaintenanceBanner(null);
    setSync('account-gone');
  }, []);

  const applyDeletion = useCallback((next: AccountDeletionStatus | null) => {
    setDeletion(next);
    if (next?.dueAt == null) setDeletionDismissed(false);
  }, []);

  const refreshDeletion = useCallback(async () => {
    if (!status.server || accountGone || signingOut) return;
    setDeletionBusy(true);
    try {
      const next = await api.accountDeletionStatus();
      if (!mounted.current) return;
      applyDeletion(next);
    } catch (error) {
      if (!mounted.current) return;
      const code = errorCode(error);
      if (code === 'locked') onLock();
      else if (code === 'account-gone') markAccountGone();
    } finally {
      if (mounted.current) setDeletionBusy(false);
    }
  }, [status.server, accountGone, signingOut, applyDeletion, onLock, markAccountGone]);

  const cancelDeletion = useCallback(async () => {
    if (deletionBusy) return;
    setDeletionBusy(true);
    try {
      const next = await api.cancelAccountDeletion();
      if (!mounted.current) return;
      applyDeletion(next);
      if (!next.pending && next.dueAt == null) announce('Your account stays');
    } catch (error) {
      if (!mounted.current) return;
      const code = errorCode(error);
      if (code === 'locked') onLock();
      else if (code === 'account-gone') markAccountGone();
      else setFailure(errorText(error));
    } finally {
      if (mounted.current) setDeletionBusy(false);
    }
  }, [deletionBusy, applyDeletion, onLock, markAccountGone]);

  useLayoutEffect(() => {
    syncScope.current = linked ? { latest: 0 } : null;
    setSync(accountGone ? 'account-gone' : linked ? 'syncing' : 'local');
    setMaintenanceBanner(null);
    return () => {
      syncScope.current = null;
    };
  }, [linked, status.server, accountGone]);

  const runSync = useCallback(async () => {
    const scope = syncScope.current;
    if (!scope) return;
    const request = ++scope.latest;
    const isCurrent = () => syncScope.current === scope && scope.latest === request;
    setSync(previous => (previous === 'maintenance' ? previous : 'syncing'));
    try {
      const result = await api.syncNow();
      if (!isCurrent()) return;
      setSync(result?.state ?? 'local');
      setMaintenanceBanner(result?.state === 'maintenance' ? result.banner : null);
      setFailure(current => (current === ACCOUNT_BLOCKED_TEXT ? '' : current));
      if (result) {
        await reload(isCurrent);
        if (isCurrent()) void refreshDeletion();
      }
    } catch (error) {
      if (!isCurrent()) return;
      const code = errorCode(error);
      if (code === 'locked') return onLock();
      if (code === 'account-gone') {
        markAccountGone();
        await reload();
        return;
      }
      setMaintenanceBanner(null);
      setSync(code === 'unreachable' ? 'offline' : code === 'sync-unavailable' ? 'unavailable' : 'failed');
      if (code === 'account-blocked') setFailure(errorText(error));
      await reload(isCurrent);
      if (isCurrent()) void refreshDeletion();
    }
  }, [reload, onLock, refreshDeletion, markAccountGone]);

  const changed = useCallback(async () => {
    await reload();
    if (!linked) return;
    clearTimeout(syncTimer.current);
    syncTimer.current = setTimeout(() => void runSync(), 800);
  }, [reload, runSync, linked]);

  useEffect(() => {
    void reload();
  }, [reload]);

  useEffect(() => receiveBackupOutcome(status.account), [status.account]);

  useEffect(() => {
    if (status.protection !== 'none') return;
    announce(`${NOT_KEPT} ${keyReminder}`);
  }, [status.protection, keyReminder]);

  useEffect(() => {
    if (!linked) return;
    void runSync();
    const timer = setInterval(() => void runSync(), 5 * 60 * 1000);
    return () => {
      clearInterval(timer);
      clearTimeout(syncTimer.current);
    };
  }, [linked, status.server, runSync]);

  useEffect(() => {
    const el = pageEl.current;
    if (!el || page?.kind !== 'security') return;
    el.scrollTop = securityScroll.current;
    const record = () => {
      securityScroll.current = el.scrollTop;
    };
    el.addEventListener('scroll', record, { passive: true });
    return () => el.removeEventListener('scroll', record);
  }, [page]);

  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const observer = new ResizeObserver(([entry]) => {
      const width = entry.contentRect.width;
      setLayout(width < 640 ? 'narrow' : width < 1100 ? 'medium' : 'wide');
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  useSplitter(sidebarSplit, {
    min: WIDTHS.sidebar[0],
    max: WIDTHS.sidebar[1],
    reset: WIDTHS.sidebar[2],
    get: () =>
      rail
        ? WIDTHS.sidebar[0]
        : Number.parseFloat(getComputedStyle(root.current as HTMLElement).getPropertyValue('--sidebar-w')),
    set: value => root.current?.style.setProperty('--sidebar-w', `${value}px`),
    collapse: force => setCollapsed(current => (force === undefined ? !current : force))
  });
  useSplitter(listSplit, {
    min: WIDTHS.list[0],
    max: WIDTHS.list[1],
    reset: WIDTHS.list[2],
    get: () => Number.parseFloat(getComputedStyle(root.current as HTMLElement).getPropertyValue('--list-w')),
    set: value => root.current?.style.setProperty('--list-w', `${value}px`)
  });

  const visible = useMemo(() => {
    const list = items.filter(
      item => inScope(item, scope) && (!typeFilter || item.kind === typeFilter) && matches(item, query)
    );
    if (sort === 'title') return list.sort((a, b) => a.title.localeCompare(b.title));
    const key = sort === 'created' ? 'created' : 'updated';
    return list.sort((a, b) => b[key] - a[key]);
  }, [items, scope, typeFilter, query, sort]);

  const byHandle = useCallback((handle: number | null) => items.find(item => item.handle === handle), [items]);
  const qrItem =
    qr &&
    view.kind === 'item' &&
    !page &&
    !checked.size &&
    active === qr.handle &&
    detail?.handle === qr.handle &&
    detail.updated === qr.updated &&
    detail.otpAccount !== null &&
    visible.some(item => item.handle === qr.handle && item.updated === qr.updated && !item.trashed)
      ? detail
      : null;
  const closeQr = useCallback(() => setQr(null), []);

  useLayoutEffect(() => {
    if (qr && !qrItem) closeQr();
  }, [qr, qrItem, closeQr]);
  const count = (target: Scope) => items.filter(item => inScope(item, target)).length;

  useEffect(() => {
    if (!snapshot) return;
    if (active !== null && byHandle(active) && visible.some(item => item.handle === active)) return;
    const first = visible[0]?.handle ?? null;
    setActive(first);
    setCursor(first);
  }, [snapshot, visible, active, byHandle]);

  useEffect(() => {
    let alive = true;
    if (active === null || !snapshot) {
      setDetail(null);
      return;
    }
    api
      .detail(active)
      .then(next => alive && setDetail(next))
      .catch(error => {
        if (errorCode(error) === 'locked') onLock();
      });
    return () => {
      alive = false;
    };
  }, [active, snapshot, onLock]);

  const guard = (next: () => void) => {
    if (restoring.current || saving.current) return announce('Still working. Keep Obsidian open.');
    if (!dirty.current) return next();
    openDialog({
      title: 'Discard this item?',
      body: () => <p className="c-secondary">What you entered has not been saved.</p>,
      actions: close => (
        <>
          <button type="button" className="btn" data-autofocus onClick={close}>
            Keep editing
          </button>
          <button
            type="button"
            className="btn btn--danger"
            onClick={() => {
              dirty.current = false;
              close();
              next();
            }}
          >
            Discard
          </button>
        </>
      )
    });
  };

  const goScope = (next: Scope) =>
    guard(() => {
      setScope(next);
      setShowItem(false);
      setPage(null);
      setTypeFilter(null);
      setChecked(new Set());
      setView({ kind: 'item' });
    });

  const select = (handle: number, open = false) =>
    guard(() => {
      setChecked(new Set());
      setActive(handle);
      setCursor(handle);
      if (open && layout === 'narrow') {
        setShowItem(true);
        requestAnimationFrame(() => detailEl.current?.focus());
      }
      setView({ kind: 'item' });
    });

  const showFlash = (handle: number, text: string) => {
    setFlash({ handle, text });
    announce(text);
    setTimeout(() => setFlash(current => (current?.handle === handle && current.text === text ? null : current)), 1500);
  };

  const copyFrom = async (item: ItemSummary, field: string, what: string) => {
    try {
      await api.copy(item.handle, field);
      showFlash(item.handle, `${what} copied`);
    } catch (error) {
      setFailure(errorText(error));
    }
  };

  const userField = (item: ItemSummary) =>
    item.copyable.includes('username') ? 'username' : item.copyable.includes('email') ? 'email' : null;

  const lock = () => {
    syncScope.current = null;
    setMaintenanceBanner(null);
    setSync('local');
    closeQr();
    closeOverlays();
    void api.lock();
  };

  useEffect(() => {
    const lockKeys = (event: globalThis.KeyboardEvent) => {
      const key = event.key.toLowerCase();
      const pressed = key === 'l' || (event.code === 'KeyL' && !/\p{Script=Latin}/u.test(key));
      if (!(event.ctrlKey || event.metaKey) || !event.shiftKey || !pressed) return;
      event.preventDefault();
      lock();
    };
    addEventListener('keydown', lockKeys);
    return () => removeEventListener('keydown', lockKeys);
  });

  const openForm = (mode: FormMode) =>
    guard(() => {
      dirty.current = false;
      setChecked(new Set());
      setPage(null);
      setView({ kind: 'form', mode });
    });

  const canEdit = useCallback(
    (handle: number) =>
      lastReport?.editable !== false && lastReport?.entries.find(entry => entry.handle === handle)?.editable !== false,
    [lastReport]
  );
  const openItemMenu = useRef<{ handle: number; close: () => void } | null>(null);
  useLayoutEffect(() => {
    const menu = openItemMenu.current;
    if (menu && !canEdit(menu.handle)) menu.close();
  }, [canEdit]);

  const editActive = async (handle = active) => {
    if (handle === null || !canEdit(handle)) return;
    try {
      const fresh = await api.detail(handle);
      openForm({ kind: 'edit', detail: fresh });
    } catch (error) {
      setFailure(errorText(error));
    }
  };

  const defaultVault = () =>
    scope.kind === 'vault' ? scope.id : (vaults.find(vault => vault.personal)?.id ?? vaults[0]?.id ?? '');

  const typePicker = (anchor: HTMLElement, vault = defaultVault()) => {
    const ids = Object.keys(TYPES).filter(id => TYPES[id].creatable);
    openPopover(
      anchor,
      close => (
        <TypePicker
          ids={ids}
          onChoose={id => {
            close();
            openForm({ kind: 'new', type: id, vault });
          }}
        />
      ),
      {
        className: 'picker',
        label: 'New item',
        align: anchor === newButton.current ? 'end' : 'start'
      }
    );
  };

  const trash = (handles: number[]) =>
    guard(async () => {
      setView(current => (current.kind === 'form' ? { kind: 'item' } : current));
      try {
        await api.trash(handles);
        setChecked(new Set());
        setView(current => (current.kind === 'bulk' ? { kind: 'item' } : current));
        announce(`${handles.length === 1 ? 'Item' : plural(handles.length, 'item')} moved to trash`);
        await changed();
      } catch (error) {
        setFailure(errorText(error));
      }
    });

  const toggleFavourite = async (item: ItemSummary) => {
    try {
      await api.setFavourite(item.handle, !item.favourite);
      await changed();
    } catch (error) {
      setFailure(errorText(error));
    }
  };

  const restore = async (handle: number) => {
    try {
      await api.restore(handle);
      announce('Item restored');
      await changed();
    } catch (error) {
      setFailure(errorText(error));
    }
  };

  const deleteForever = (item: ItemSummary) =>
    openDialog({
      title: 'Delete this item forever?',
      body: () => (
        <p className="c-secondary">
          {item.title} is removed from this vault and from every device it syncs to. This cannot be undone.
        </p>
      ),
      actions: close => (
        <>
          <button type="button" className="btn" data-autofocus onClick={close}>
            Cancel
          </button>
          <button
            type="button"
            className="btn btn--danger"
            onClick={async () => {
              close();
              try {
                await api.deleteForever(item.handle);
                announce('Item deleted');
                await changed();
              } catch (error) {
                setFailure(errorText(error));
              }
            }}
          >
            Delete forever
          </button>
        </>
      )
    });

  const itemMenu = (anchor: Anchor, handle: number) => {
    const ids = checked.has(handle) ? [...checked] : [handle];
    if (ids.length > 1) {
      return openMenu(
        anchor,
        [
          {
            label: `Move ${ids.length} items to trash`,
            icon: 'action.delete',
            danger: true,
            onSelect: () => trash(ids)
          }
        ],
        { label: `${ids.length} items` }
      );
    }
    const item = byHandle(handle);
    if (!item) return;
    const editable = canEdit(handle);
    const show = (entries: (MenuEntry | false)[]) => {
      const close = openMenu(anchor, entries, {
        label: item.title,
        onClose: () => {
          if (openItemMenu.current?.close === close) openItemMenu.current = null;
        }
      });
      if (editable) openItemMenu.current = { handle, close };
    };
    if (item.trashed) {
      if (!editable) return;
      return show([
        { label: 'Restore', icon: 'action.restore', onSelect: () => void restore(handle) },
        { sep: true },
        { label: 'Delete forever', icon: 'action.delete', danger: true, onSelect: () => deleteForever(item) }
      ]);
    }
    const who = userField(item);
    const entries: (MenuEntry | false)[] = [
      Boolean(who) && {
        label: `Copy ${userLabel(who ?? '').toLowerCase()}`,
        icon: 'field.username',
        kbd: `${MOD}B`,
        onSelect: () => void copyFrom(item, who as string, userLabel(who as string))
      },
      item.copyable.includes('password') && {
        label: 'Copy password',
        icon: 'action.copy',
        kbd: `${MOD}C`,
        onSelect: () => void copyFrom(item, 'password', 'Password')
      },
      item.copyable.includes('totp') && {
        label: 'Copy one-time code',
        icon: 'field.totp',
        kbd: `${MOD}T`,
        onSelect: () => void copyFrom(item, 'totp', 'One-time code')
      },
      Boolean(item.host) && {
        label: 'Open website',
        icon: 'action.open',
        onSelect: () => void openWebsite(handle)
      },
      editable && { sep: true },
      editable && {
        label: 'Edit',
        icon: 'action.edit',
        kbd: `${MOD}E`,
        onSelect: () => {
          setActive(handle);
          setCursor(handle);
          void editActive(handle);
        }
      },
      editable && {
        label: item.favourite ? 'Remove from favorites' : 'Add to favorites',
        icon: 'action.favourite',
        onSelect: () => void toggleFavourite(item)
      },
      editable &&
        linked &&
        canShare(item) && {
          label: 'Share by link',
          icon: 'action.share-link',
          onSelect: () => openShare(item)
        },
      { label: 'History', icon: 'action.history', onSelect: () => void showHistory(item) },
      anchor instanceof HTMLElement &&
        !checked.size &&
        detail?.handle === handle &&
        detail.otpAccount !== null && {
          label: 'Show setup QR code…',
          icon: 'action.scan',
          onSelect: () => setQr({ handle, updated: item.updated, origin: anchor })
        },
      editable && { sep: true },
      editable && { label: 'Move to trash', icon: 'action.delete', danger: true, onSelect: () => trash([handle]) }
    ];
    show(entries);
  };

  const scopeLabel = (target: Scope) => {
    if (target.kind === 'vault') return vaults.find(vault => vault.id === target.id)?.name ?? 'Vault';
    if (target.kind === 'tag') return target.id;
    return { all: 'All items', favourites: 'Favorites', codes: 'One-time codes', trash: 'Trash' }[target.kind];
  };

  const scopeMenu = (anchor: HTMLElement) =>
    openMenu(
      anchor,
      [
        {
          label: 'All items',
          icon: 'nav.all-items',
          count: count({ kind: 'all' }),
          checked: scope.kind === 'all',
          onSelect: () => goScope({ kind: 'all' })
        },
        {
          label: 'Favorites',
          icon: 'nav.favourites',
          count: count({ kind: 'favourites' }),
          checked: scope.kind === 'favourites',
          onSelect: () => goScope({ kind: 'favourites' })
        },
        { heading: 'Vaults' },
        ...vaults.map(vault => ({
          label: vault.name,
          tile: <VaultTile vault={vault} />,
          count: count({ kind: 'vault', id: vault.id }),
          checked: same(scope, { kind: 'vault', id: vault.id }),
          onSelect: () => goScope({ kind: 'vault', id: vault.id })
        })),
        { sep: true },
        ...vaults
          .filter(vault => vault.personal && same(scope, { kind: 'vault', id: vault.id }))
          .map(vault => ({ label: 'Rename vault', icon: 'action.edit', onSelect: () => vaultDialog(vault) })),
        { label: 'New vault', icon: 'action.new-vault', onSelect: () => vaultDialog() }
      ],
      { label: 'Show items from' }
    );

  const vaultDialog = (vault?: VaultView) =>
    openDialog({
      title: vault ? 'Rename vault' : 'New vault',
      body: close => (
        <VaultForm
          vault={vault}
          close={close}
          onSaved={async id => {
            await changed();
            if (!vault) goScope({ kind: 'vault', id });
            announce(vault ? 'Vault saved' : 'Vault created');
          }}
        />
      ),
      actions: () => (
        <button type="submit" form="vault-form" className="btn btn--primary copy-key">
          <Icon name="action.confirm" size={20} />
          {vault ? 'Save' : 'Create vault'}
        </button>
      )
    });

  const accountMenu = (anchor: HTMLElement) =>
    openMenu(
      anchor,
      [
        {
          heading:
            [status.email, status.server && serverHost(status.server), emailShown && syncLabel]
              .filter(Boolean)
              .join(' · ') || 'This device only'
        },
        !status.server && { label: 'Connect to a server', icon: 'state.synced', onSelect: connect },
        linked && { label: 'Sync now', icon: 'state.synced', onSelect: () => void runSync() },
        { label: 'Settings', icon: 'action.settings', onSelect: () => showSettings('security') },
        { label: 'Lock', icon: 'action.lock', kbd: `${MOD}Shift+L`, onSelect: lock },
        Boolean(status.server) && { sep: true },
        Boolean(status.server) && { label: 'Sign out of this device', icon: 'action.sign-out', onSelect: signOut }
      ],
      { label: 'Account', side: 'top' }
    );

  const connect = () =>
    connectServer(() => {
      onStatus();
      void reload();
    });

  const signOut = () =>
    guard(
      () =>
        void confirmSignOut(onSignedOut, onSignOutStuck, pending => {
          if (pending) syncScope.current = null;
          setSigningOut(pending);
        })
    );

  const openWebsite = async (handle: number, field: string | null = null) => {
    try {
      await api.openWebsite(handle, field);
    } catch (error) {
      setFailure(errorText(error));
    }
  };

  const showSettings = (tab: SettingsTab) =>
    guard(() => {
      setPage({ kind: 'settings', tab });
      setView({ kind: 'item' });
      if (tab === 'security' && onWindows()) onStatus();
    });

  const showSecurity = () =>
    guard(() => {
      setSecurityOpened(true);
      setPage({ kind: 'security' });
      setView({ kind: 'item' });
    });

  const showImport = () =>
    guard(() => {
      setPage({ kind: 'import', back: null });
      setView({ kind: 'item' });
    });

  const openFinding = (handle: number) => {
    setPage(null);
    setScope({ kind: 'all' });
    setTypeFilter(null);
    setChecked(new Set());
    setView({ kind: 'item' });
    setActive(handle);
    setCursor(handle);
    setShowItem(true);
    requestAnimationFrame(() => detailEl.current?.focus());
  };

  const checkRows = (next: Set<number>, at = cursor) =>
    guard(() => {
      setChecked(next);
      setCursor(at);
      setView({ kind: next.size ? 'bulk' : 'item' });
    });

  const toggleCheck = (handle: number) => {
    const next = new Set(checked);
    if (!next.size && active !== null && active !== handle) next.add(active);
    if (next.has(handle)) next.delete(handle);
    else next.add(handle);
    checkRows(next, handle);
  };

  const checkRange = (from: number, to: number) => {
    const ids = visible.map(item => item.handle);
    const [a, b] = [ids.indexOf(from), ids.indexOf(to)].sort((x, y) => x - y);
    checkRows(new Set([...checked, ...ids.slice(a, b + 1)]), to);
  };

  const clearChecks = () => {
    setChecked(new Set());
    setView({ kind: 'item' });
  };

  const rowClick = (event: MouseEvent<HTMLDivElement>) => {
    const row = (event.target as HTMLElement).closest<HTMLElement>('.row');
    if (!row) return;
    const handle = Number(row.dataset.id);
    if ((event.target as HTMLElement).closest('.row__check') || event.ctrlKey || event.metaKey) toggleCheck(handle);
    else if (event.shiftKey && cursor !== null) checkRange(cursor, handle);
    else select(handle, true);
  };

  const rowMenu = (event: MouseEvent<HTMLDivElement>) => {
    const row = (event.target as HTMLElement).closest<HTMLElement>('.row');
    if (!row) return;
    event.preventDefault();
    const handle = Number(row.dataset.id);
    const anchor = { x: event.clientX, y: event.clientY, focusTarget: listEl.current ?? undefined };
    guard(() => {
      if (!checked.size) select(handle);
      itemMenu(anchor, handle);
    });
  };

  const listKeys = (event: KeyboardEvent<HTMLDivElement>) => {
    const ids = visible.map(item => item.handle);
    if (!ids.length) return;
    const at = Math.max(0, ids.indexOf(cursor ?? -1));
    const mod = event.ctrlKey || event.metaKey;
    const to = ({ ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: ids.length - 1 } as Record<string, number>)[
      event.key
    ];
    if (to !== undefined) {
      event.preventDefault();
      const handle = ids[Math.max(0, Math.min(ids.length - 1, to))];
      if (event.shiftKey) {
        const next = new Set(checked);
        if (!next.size && active !== null) next.add(active);
        next.add(handle);
        checkRows(next, handle);
      } else if (checked.size) setCursor(handle);
      else select(handle);
      document.getElementById(`item-${handle}`)?.scrollIntoView({ block: 'nearest' });
    } else if (event.key === ' ') {
      event.preventDefault();
      toggleCheck(ids[at]);
    } else if (event.key === 'Enter' && !checked.size) {
      event.preventDefault();
      select(ids[at], true);
      if (layout !== 'narrow') detailEl.current?.focus();
    } else if (event.key === 'Escape' && checked.size) {
      clearChecks();
    } else if (event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) {
      event.preventDefault();
      const rect = document.getElementById(`item-${ids[at]}`)?.getBoundingClientRect();
      if (rect) itemMenu({ x: rect.left + 40, y: rect.bottom - 8, focusTarget: listEl.current ?? undefined }, ids[at]);
    } else if (mod && event.key.toLowerCase() === 'a') {
      event.preventDefault();
      checkRows(new Set(ids));
    } else if (mod && ['c', 'b', 't'].includes(event.key.toLowerCase()) && !getSelection()?.toString()) {
      const item = byHandle(ids[at]);
      if (!item) return;
      const key = event.key.toLowerCase();
      const field = key === 'c' ? 'password' : key === 't' ? 'totp' : userField(item);
      const what = key === 'c' ? 'Password' : key === 't' ? 'One-time code' : userLabel(field ?? '');
      if (field && item.copyable.includes(field)) {
        event.preventDefault();
        void copyFrom(item, field, what);
      }
    }
  };

  const rootKeys = (event: KeyboardEvent<HTMLDivElement>) => {
    const mod = event.ctrlKey || event.metaKey;
    const typing = (event.target as HTMLElement).matches('input, textarea, select');
    const key = event.key.toLowerCase();
    if ((event.target as HTMLElement).closest('dialog')) return;
    if ((mod && key === 'f') || (event.key === '/' && !typing)) {
      event.preventDefault();
      if (restoring.current || saving.current) return;
      if (page) setPage(null);
      if (layout === 'narrow' && view.kind !== 'form') setShowItem(false);
      requestAnimationFrame(() => {
        search.current?.focus();
        search.current?.select();
      });
    } else if (mod && key === 'n' && newButton.current) {
      event.preventDefault();
      typePicker(newButton.current);
    } else if (mod && event.key === '\\') {
      event.preventDefault();
      setCollapsed(!collapsed);
      announce(collapsed ? 'Sidebar expanded' : 'Sidebar collapsed');
    } else if (mod && key === 'e' && view.kind === 'item' && active !== null && !page) {
      event.preventDefault();
      void editActive();
    } else if (event.key === 'F6') {
      event.preventDefault();
      const panes = [
        root.current?.querySelector<HTMLElement>('.nav-row[aria-current="true"]') ??
          root.current?.querySelector<HTMLElement>('.nav-row'),
        visible.length ? listEl.current : search.current,
        page ? root.current?.querySelector<HTMLElement>('.vault__page') : detailEl.current
      ].filter((el): el is HTMLElement => Boolean(el) && (el as HTMLElement).offsetParent !== null);
      const at = panes.findIndex(el =>
        el.closest('.sidebar, .list-pane, .detail-pane, .vault__page')?.contains(document.activeElement)
      );
      panes[(at + (event.shiftKey ? -1 : 1) + panes.length) % panes.length]?.focus();
    }
  };

  const navRow = (label: string, lead: ReactNode, target: Scope, total?: number) => (
    <button
      key={label + ('id' in target ? target.id : '')}
      type="button"
      className="nav-row"
      title={rail ? label : undefined}
      aria-label={total != null ? `${label}, ${plural(total, 'item')}` : label}
      aria-current={!page && same(target, scope) ? 'true' : undefined}
      onClick={() => goScope(target)}
    >
      {lead}
      <span className="nav-row__label">{label}</span>
    </button>
  );

  const tags = [...new Set(items.filter(item => !item.trashed).flatMap(item => item.tags))].sort();
  const multi = checked.size > 0;
  const groupOf = (item: ItemSummary) =>
    sort === 'title'
      ? item.title.slice(0, 1).toUpperCase()
      : sort === 'created'
        ? String(new Date(item.created * 1000).getFullYear())
        : recency(item.updated);
  const groups: [string, ItemSummary[]][] = [];
  for (const item of visible) {
    const name = groupOf(item);
    const last = groups[groups.length - 1];
    if (last && last[0] === name) last[1].push(item);
    else groups.push([name, [item]]);
  }
  const vaultOf = (id: string) => vaults.find(vault => vault.id === id);
  const label = scopeLabel(scope);
  const syncLabel = SYNC_LABEL[sync];
  const displayName = snapshot?.accountName ?? null;
  const who = displayName ?? accountName(status);
  const emailShown = displayName && ['syncing', 'synced'].includes(sync) ? status.email : null;

  const emptyState = () => {
    if (!snapshot) return <div role="status" aria-label="Loading items" />;
    if (query) {
      return (
        <div className="empty">
          <p className="empty__title">No items match "{query}".</p>
          <p>
            {typeFilter || scope.kind !== 'all'
              ? `Searched ${typeFilter ? `${typeOf(typeFilter).label.toLowerCase()} items in ` : ''}${label}.`
              : 'Search looks at titles, usernames, websites, types and tags.'}
          </p>
          <div className="cluster cluster--wrap">
            <button
              type="button"
              className="btn"
              onClick={() => {
                setQuery('');
                search.current?.focus();
              }}
            >
              Clear search
            </button>
            {(typeFilter || scope.kind !== 'all') && (
              <button
                type="button"
                className="btn btn--ghost"
                onClick={() => {
                  setTypeFilter(null);
                  setScope({ kind: 'all' });
                  search.current?.focus();
                }}
              >
                Search all items
              </button>
            )}
          </div>
        </div>
      );
    }
    if (scope.kind === 'trash') {
      return (
        <div className="empty">
          <p className="empty__title">Trash is empty.</p>
          <p>Items you move to trash stay here until you delete them forever.</p>
        </div>
      );
    }
    if (scope.kind === 'favourites') {
      return (
        <div className="empty">
          <p className="empty__title">No favorites yet.</p>
          <p>Mark an item with the star to keep it here.</p>
        </div>
      );
    }
    const newHere = (
      <button type="button" className="btn btn--primary" onClick={event => typePicker(event.currentTarget)}>
        <Icon name="action.add" />
        New item
      </button>
    );
    if (!items.some(item => !item.trashed)) {
      return (
        <div className="empty">
          <p className="empty__title">Your vault is empty.</p>
          <p>Add your first item, or bring your items from another password manager.</p>
          <div className="cluster cluster--wrap">
            {newHere}
            <button type="button" className="btn" onClick={showImport}>
              <Icon name="action.import" />
              Import items
            </button>
          </div>
        </div>
      );
    }
    return (
      <div className="empty">
        <p className="empty__title">
          {label} has no {typeFilter ? `${typeOf(typeFilter).label.toLowerCase()} ` : ''}items.
        </p>
        <div className="cluster cluster--wrap">{newHere}</div>
      </div>
    );
  };

  const detailPane = () => {
    if (view.kind === 'form') {
      return (
        <ItemForm
          key={view.mode.kind === 'edit' ? `edit-${view.mode.detail.handle}` : `new-${view.mode.type}`}
          mode={view.mode}
          vaults={vaults}
          onDirty={value => {
            dirty.current = value;
          }}
          onSaving={value => {
            saving.current = value;
            if (value) detailEl.current?.focus({ preventScroll: true });
          }}
          onCancel={() =>
            guard(() => {
              dirty.current = false;
              setView({ kind: 'item' });
              detailEl.current?.focus();
            })
          }
          onSaved={async handle => {
            dirty.current = false;
            setView({ kind: 'item' });
            if (view.mode.kind === 'new') {
              setScope({ kind: 'all' });
              setQuery('');
              setTypeFilter(null);
            }
            await changed();
            setActive(handle);
            setCursor(handle);
            setShowItem(true);
            requestAnimationFrame(() => detailEl.current?.focus());
          }}
        />
      );
    }
    if (view.kind === 'bulk') {
      const ids = [...checked];
      return (
        <div className="bulk">
          <div className="cluster">
            <h2 className="t-heading">{ids.length} items selected</h2>
          </div>
          <ul className="bulk__list">
            {ids.slice(0, 6).map(handle => {
              const item = byHandle(handle);
              return (
                item && (
                  <li key={handle}>
                    <Tile glyph={typeOf(item.kind).icon} color={typeOf(item.kind).color} />
                    <span className="truncate">{item.title}</span>
                  </li>
                )
              );
            })}
            {ids.length > 6 && <li className="c-secondary">and {ids.length - 6} more</li>}
          </ul>
          <div className="cluster cluster--wrap">
            <button type="button" className="btn" onClick={() => trash(ids)}>
              <Icon name="action.delete" />
              Move to trash
            </button>
            <button type="button" className="btn btn--ghost" onClick={clearChecks}>
              Clear selection
            </button>
          </div>
        </div>
      );
    }
    if (!detail || detail.handle !== active) {
      return <div className="detail__blank">{items.length && active === null ? 'No item selected' : ''}</div>;
    }
    const summary = byHandle(detail.handle);
    return (
      <DetailView
        detail={detail}
        vault={vaultOf(detail.vault)}
        editable={canEdit(detail.handle)}
        findings={findingsByItem.get(detail.handle)}
        onEdit={() => void editActive()}
        onFavourite={() => summary && void toggleFavourite(summary)}
        onShare={linked && canShare(detail) ? () => openShare(detail) : undefined}
        onMore={anchor => itemMenu(anchor, detail.handle)}
        onRestore={() => void restore(detail.handle)}
        onDelete={() => summary && deleteForever(summary)}
        onOpen={field => void openWebsite(detail.handle, field)}
      />
    );
  };

  return (
    <div
      ref={root}
      className="vault"
      data-platform="desktop"
      data-layout={layout}
      data-sidebar={rail ? 'rail' : 'expanded'}
      data-stack={view.kind === 'form' || showItem ? 'detail' : 'list'}
      onKeyDown={rootKeys}
    >
      <SshApprovals status={status} onFailure={setFailure} />
      {qr && qrItem && (
        <SetupQr
          handle={qrItem.handle}
          title={qrItem.title}
          account={qrItem.otpAccount ?? ''}
          origin={qr.origin}
          onClose={closeQr}
          onLock={onLock}
        />
      )}
      <nav className="sidebar" aria-label="Vaults and filters">
        <div className="sidebar__brand" role="img" aria-label="Obsidian" />
        <div className="sidebar__scroll">
          <div className="nav-list">
            {navRow('All items', <Icon name="nav.all-items" size={20} />, { kind: 'all' }, count({ kind: 'all' }))}
            {navRow(
              'Favorites',
              <Icon name="nav.favourites" size={20} />,
              { kind: 'favourites' },
              count({ kind: 'favourites' })
            )}
            {navRow(
              'One-time codes',
              <Icon name="field.totp" size={20} />,
              { kind: 'codes' },
              count({ kind: 'codes' })
            )}
            <button
              type="button"
              className="nav-row"
              title={rail ? 'Security check' : undefined}
              aria-label="Security check"
              aria-current={page?.kind === 'security' ? 'true' : undefined}
              onClick={showSecurity}
            >
              <Icon name="nav.security" size={20} />
              <span className="nav-row__label">Security check</span>
            </button>
          </div>
          <div className="nav-head">
            <span>Vaults</span>
            <button
              type="button"
              className="icon-btn icon-btn--sm"
              aria-label="New vault"
              data-tip="end"
              onClick={() => vaultDialog()}
            >
              <Icon name="action.add" size={14} />
            </button>
          </div>
          <div className="nav-list">
            {vaults.map(vault =>
              navRow(
                vault.name,
                <Icon name={vaultIcon(vault)} size={20} />,
                { kind: 'vault', id: vault.id },
                count({ kind: 'vault', id: vault.id })
              )
            )}
          </div>
          {tags.length > 0 && (
            <>
              <div className="nav-head nav-section--optional">
                <span>Tags</span>
              </div>
              <div className="nav-list nav-section--optional">
                {tags.map(tag =>
                  navRow(
                    tag,
                    <Icon name="nav.tags" size={20} />,
                    { kind: 'tag', id: tag },
                    count({ kind: 'tag', id: tag })
                  )
                )}
              </div>
            </>
          )}
          <div className="nav-list nav-list--more">
            <button
              type="button"
              className="nav-row"
              title={rail ? 'Shared links' : undefined}
              aria-label="Shared links"
              aria-current={page?.kind === 'shared' ? 'true' : undefined}
              onClick={() =>
                guard(() => {
                  setPage({ kind: 'shared' });
                  setView({ kind: 'item' });
                })
              }
            >
              <Icon name="action.share-link" size={20} />
              <span className="nav-row__label">Shared links</span>
            </button>
            {navRow('Trash', <Icon name="nav.trash" size={20} />, { kind: 'trash' }, count({ kind: 'trash' }))}
          </div>
        </div>
        <div className="sidebar__foot">
          <button
            type="button"
            className="nav-row"
            title={rail ? 'Settings' : undefined}
            aria-label="Settings"
            aria-current={page && ['settings', 'import', 'restore'].includes(page.kind) ? 'true' : undefined}
            onClick={() => showSettings('security')}
          >
            <Icon name="nav.settings" size={20} />
            <span className="nav-row__label">Settings</span>
          </button>
          <button
            type="button"
            className="nav-row"
            title={rail ? 'Lock vault' : undefined}
            aria-label="Lock vault"
            onClick={lock}
          >
            <Icon name="action.lock" size={20} />
            <span className="nav-row__label">Lock vault</span>
          </button>
          <div className="account">
            <button
              type="button"
              className="account__who"
              aria-haspopup="menu"
              aria-expanded="false"
              aria-label={`Account: ${[who ?? 'local vault', emailShown, syncLabel.toLowerCase()].filter(Boolean).join(', ')}`}
              onClick={event => accountMenu(event.currentTarget)}
            >
              <span className="avatar" aria-hidden="true">
                {displayName || status.email ? (
                  initials(displayName ?? status.email ?? '')
                ) : (
                  <Icon name={status.server ? 'state.synced' : 'device.laptop'} size={14} />
                )}
              </span>
              <span className="account__text">
                <span className="account__name">{who ?? 'Local vault'}</span>
                <span className="account__sync">
                  {sync !== 'local' && !emailShown && (
                    <Icon
                      name={
                        sync === 'maintenance' || sync === 'account-gone'
                          ? 'status.warning'
                          : sync === 'offline' || sync === 'unavailable' || sync === 'failed'
                            ? 'state.offline'
                            : 'state.synced'
                      }
                      size={12}
                    />
                  )}
                  <span className="truncate">{emailShown ?? syncLabel}</span>
                </span>
              </span>
            </button>
            {layout === 'wide' && (
              <button
                type="button"
                className="icon-btn"
                aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
                data-tip={rail ? 'right' : 'top-end'}
                onClick={() => {
                  setCollapsed(!collapsed);
                  announce(collapsed ? 'Sidebar expanded' : 'Sidebar collapsed');
                }}
              >
                <Icon name={collapsed ? 'action.expand-sidebar' : 'action.collapse-sidebar'} />
              </button>
            )}
          </div>
        </div>
      </nav>
      <main className="vault__main">
        <div ref={sidebarSplit} className="splitter splitter--sidebar" aria-label="Resize sidebar" />
        <section className="list-pane" aria-label="Item list" hidden={Boolean(page)}>
          <div>
            <div className={rail ? 'vault-search vault-search--rail' : 'vault-search'}>
              <div className="input-box vault-search__field">
                <Icon name="action.search" size={20} />
                <input
                  ref={search}
                  type="text"
                  role="searchbox"
                  aria-label={`Search ${label}`}
                  placeholder={`Search ${scope.kind === 'all' ? 'all items' : label}`}
                  autoComplete="off"
                  spellCheck={false}
                  value={query}
                  onChange={event => setQuery(event.target.value)}
                  onKeyDown={event => {
                    if (event.key === 'ArrowDown') {
                      event.preventDefault();
                      listEl.current?.focus();
                    } else if (event.key === 'Escape' && query) {
                      event.preventDefault();
                      setQuery('');
                    }
                  }}
                />
                <button
                  type="button"
                  className="icon-btn"
                  aria-label="Clear search"
                  hidden={!query}
                  onClick={() => {
                    setQuery('');
                    search.current?.focus();
                  }}
                >
                  <Icon name="action.close" size={18} />
                </button>
                <span className="kbd" aria-hidden="true" hidden={Boolean(query)}>
                  /
                </span>
              </div>
              <button
                ref={newButton}
                type="button"
                className="btn vault-search__add"
                aria-label="New item"
                aria-haspopup="dialog"
                aria-expanded="false"
                aria-keyshortcuts="Control+N"
                onClick={event => typePicker(event.currentTarget)}
              >
                <Icon name="action.add" size={24} />
              </button>
            </div>
            <div className="list-pane__head">
              <h1 className="grow cluster">
                <button
                  type="button"
                  className="switcher"
                  aria-haspopup="menu"
                  aria-expanded="false"
                  onClick={event => scopeMenu(event.currentTarget)}
                >
                  <span className="truncate">{label}</span>
                  <Icon name="chevron.down" size={20} />
                </button>
              </h1>
              <div className="list-pane__filters">
                {layout === 'narrow' && multi ? (
                  <button
                    type="button"
                    className="btn btn--quiet"
                    onClick={() => {
                      setShowItem(true);
                      requestAnimationFrame(() => detailEl.current?.focus());
                    }}
                  >
                    {checked.size} selected
                  </button>
                ) : (
                  <span className={multi ? 'count' : 'sr-only'}>
                    {!snapshot ? '' : multi ? `${checked.size} selected` : plural(visible.length, 'item')}
                  </span>
                )}
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={`Filter: ${typeFilter ? typeOf(typeFilter).label : 'All types'}`}
                  aria-pressed={Boolean(typeFilter)}
                  data-tip="end"
                  aria-haspopup="menu"
                  aria-expanded="false"
                  onClick={event => {
                    const present = Object.keys(TYPES).filter(id =>
                      items.some(item => inScope(item, scope) && item.kind === id)
                    );
                    openMenu(
                      event.currentTarget,
                      [
                        { label: 'All types', checked: !typeFilter, onSelect: () => setTypeFilter(null) },
                        { sep: true },
                        ...present.map(id => ({
                          label: typeOf(id).label,
                          icon: typeOf(id).icon,
                          checked: typeFilter === id,
                          count: items.filter(item => inScope(item, scope) && item.kind === id).length,
                          onSelect: () => setTypeFilter(id)
                        }))
                      ],
                      { label: 'Filter by type' }
                    );
                  }}
                >
                  <Icon name="action.filter" size={20} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  aria-label={`Sort: ${SORTS.find(([id]) => id === sort)?.[1]}`}
                  data-tip="end"
                  aria-haspopup="menu"
                  aria-expanded="false"
                  onClick={event =>
                    openMenu(
                      event.currentTarget,
                      SORTS.map(([id, text]) => ({ label: text, checked: sort === id, onSelect: () => setSort(id) })),
                      { label: 'Sort by' }
                    )
                  }
                >
                  <Icon name="action.sort" size={20} />
                </button>
              </div>
            </div>
            <div className="list-pane__tools">
              {status.server &&
                (accountGone || deletion?.pending != null || (deletion?.dueAt != null && !deletionDismissed)) && (
                  <AccountDeletionBanner
                    server={status.server}
                    account={status.account}
                    deletion={deletion}
                    accountGone={accountGone}
                    busy={deletionBusy}
                    onKeepAccount={() => void cancelDeletion()}
                    onCheckAgain={() => void refreshDeletion()}
                    onLater={deletion?.dueAt != null ? () => setDeletionDismissed(true) : undefined}
                    onLock={onLock}
                    onSignOut={signOut}
                  />
                )}
              {notKept && (
                <div className="banner status--warning">
                  <Icon name="status.warning" />
                  <span className="grow">
                    <strong>{NOT_KEPT}</strong> {keyReminder}
                  </span>
                  <button
                    type="button"
                    className="icon-btn icon-btn--sm"
                    aria-label="Dismiss"
                    onClick={() => setNotKept(false)}
                  >
                    <Icon name="action.close" size={14} />
                  </button>
                </div>
              )}
              <span className="sr-only" role="status">
                {sync === 'maintenance' && `Server maintenance. ${MAINTENANCE_DETAIL}`}
              </span>
              {sync === 'maintenance' && (
                <div className="banner status--warning">
                  <Icon name="status.warning" />
                  <div className="maintenance-notice grow">
                    <strong>Server maintenance</strong>
                    <div>{MAINTENANCE_DETAIL}</div>
                    {maintenanceBanner && (
                      <div
                        className="maintenance-notice__message"
                        role="region"
                        aria-label="Server message"
                        ref={element => {
                          if (!element) return;
                          const updateFocus = () => {
                            if (element.scrollHeight > element.clientHeight) element.tabIndex = 0;
                            else element.removeAttribute('tabindex');
                          };
                          const observer = new ResizeObserver(updateFocus);
                          observer.observe(element);
                          updateFocus();
                          return () => observer.disconnect();
                        }}
                      >
                        <bdi>{maintenanceBanner}</bdi>
                      </div>
                    )}
                  </div>
                </div>
              )}
              {sync === 'offline' && (
                <div className="banner status--neutral" role="status">
                  <Icon name="state.offline" />
                  <span>Offline. Changes are saved on this device and sync when you reconnect.</span>
                </div>
              )}
              {failure && (
                <div className="banner status--danger" role="alert">
                  <Icon name="status.danger" />
                  <span className="grow">{failure}</span>
                  <button
                    type="button"
                    className="icon-btn icon-btn--sm"
                    aria-label="Dismiss"
                    onClick={() => setFailure('')}
                  >
                    <Icon name="action.close" size={14} />
                  </button>
                </div>
              )}
            </div>
          </div>
          <div className="list-pane__scroll">
            <div
              ref={listEl}
              className="listbox"
              role="listbox"
              tabIndex={0}
              aria-label="Items"
              aria-multiselectable={multi}
              aria-activedescendant={
                cursor !== null && visible.some(item => item.handle === cursor) ? `item-${cursor}` : undefined
              }
              data-multi={multi || undefined}
              hidden={!visible.length}
              onClick={rowClick}
              onContextMenu={rowMenu}
              onKeyDown={listKeys}
              onFocus={() => {
                if (!visible.some(item => item.handle === cursor)) setCursor(visible[0]?.handle ?? null);
              }}
            >
              {groups.map(([name, rows]) => (
                <div key={name} role="group" aria-label={name}>
                  {sort === 'title' && (
                    <div className="group-head" role="presentation">
                      {name}
                    </div>
                  )}
                  {rows.map(item => (
                    <Row
                      key={item.handle}
                      item={item}
                      finding={findingsByItem.get(item.handle)?.[0]}
                      selected={multi ? checked.has(item.handle) : item.handle === active}
                      active={item.handle === cursor}
                      flash={flash?.handle === item.handle ? flash.text : undefined}
                    />
                  ))}
                </div>
              ))}
            </div>
            {!visible.length && emptyState()}
          </div>
        </section>
        <div ref={listSplit} className="splitter splitter--list" aria-label="Resize item list" hidden={Boolean(page)} />
        <section ref={detailEl} className="detail-pane" tabIndex={-1} aria-label="Item details" hidden={Boolean(page)}>
          {layout === 'narrow' && view.kind !== 'form' && (
            <button
              type="button"
              className="btn btn--quiet detail__back"
              onClick={() => {
                setShowItem(false);
                requestAnimationFrame(() => listEl.current?.focus());
              }}
            >
              <Icon name="action.back" />
              Back to items
            </button>
          )}
          {detailPane()}
        </section>
        <section
          ref={pageEl}
          className="vault__page"
          tabIndex={-1}
          aria-label={
            page?.kind === 'security'
              ? 'Security check'
              : page?.kind === 'import'
                ? 'Import'
                : page?.kind === 'restore'
                  ? 'Encrypted backup'
                  : page?.kind === 'shared'
                    ? 'Shared links'
                    : 'Settings'
          }
          hidden={!page}
        >
          {securityOpened && snapshot && (
            <div hidden={page?.kind !== 'security'}>
              <SecurityCenter
                snapshot={snapshot}
                report={report}
                reportFailure={reportFailure}
                findings={findings}
                found={found}
                refreshReport={refreshReport}
                server={status.server ? serverHost(status.server) : null}
                visible={page?.kind === 'security'}
                onOpenItem={openFinding}
                onOpenWebsite={handle => void openWebsite(handle)}
                onLock={onLock}
              />
            </div>
          )}
          {page?.kind === 'shared' && (
            <SharedLinks linked={linked} onLock={onLock} onNew={onCreated => openShare(undefined, onCreated)} />
          )}
          {page?.kind === 'settings' && (
            <Settings
              tab={page.tab}
              status={status}
              accountName={displayName}
              onChanged={() => void changed()}
              syncLabel={syncLabel}
              maintenance={sync === 'maintenance'}
              deletion={deletion}
              accountGone={accountGone}
              deletionBusy={deletionBusy}
              onTab={showSettings}
              onStatus={onStatus}
              onLock={onLock}
              onAutoLock={async minutes => {
                try {
                  await api.setAutoLock(minutes);
                  onStatus();
                } catch (error) {
                  setFailure(errorText(error));
                }
              }}
              onSync={() => void runSync()}
              onImport={() => setPage({ kind: 'import', back: page })}
              onOpenBackup={() => setPage({ kind: 'restore', back: page })}
              onConnect={connect}
              onSignOut={signOut}
              onCheckDeletion={() => void refreshDeletion()}
              onCancelDeletion={() => void cancelDeletion()}
              onDeletionChange={applyDeletion}
              onAccountGone={markAccountGone}
            />
          )}
          {page?.kind === 'import' && (
            <ImportFlow
              page
              skip={{ label: 'Cancel' }}
              onBackup={() => setPage({ kind: 'restore', back: page })}
              onDone={async imported => {
                setPage(imported ? null : page.back);
                if (imported) await changed();
              }}
            />
          )}
          {page?.kind === 'restore' && (
            <RestoreBackup
              page
              onLock={onLock}
              onApplying={applying => {
                restoring.current = applying;
              }}
              onChanged={() => void changed()}
              onCancel={() => setPage(page.back)}
              onDone={() => {
                setQuery('');
                goScope({ kind: 'all' });
                requestAnimationFrame(() => listEl.current?.focus());
              }}
            />
          )}
        </section>
      </main>
    </div>
  );
}
