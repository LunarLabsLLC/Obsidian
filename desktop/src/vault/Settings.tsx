import { type FormEvent, useState } from 'react';
import {
  type AccountDeletionStatus,
  api,
  errorCode,
  errorText,
  groupAccountId,
  type LockWatchRegistration,
  serverHost,
  type Status as VaultStatus
} from '../api';
import { FieldError, RevealInput } from '../kit/controls';
import { announce, openDialog } from '../kit/overlay';
import { ThemePicker } from '../kit/theme';
import { Icon, Status } from '../kit/visual';
import { AccountDeletionBanner, DeleteAccountDialog } from './DeleteAccount';
import { DeviceUnlock } from './DeviceUnlock';
import { onWindows } from './model';
import { OpenObsidianShortcut } from './OpenObsidianShortcut';
import { saveBackup } from './SaveBackup';

export type SettingsTab = 'security' | 'appearance';

const AUTO_LOCK = [1, 5, 15, 60];

function registration(event: string, state: LockWatchRegistration) {
  switch (state) {
    case 'registered':
      return `Obsidian is registered for ${event} notifications.`;
    case 'unavailable':
      return `Obsidian couldn’t register for ${event} notifications.`;
    case 'unregistered':
      return `Obsidian is no longer registered for ${event} notifications.`;
    case 'unknown':
      return `Obsidian can’t confirm registration for ${event} notifications.`;
  }
}

function windowsLockDescription({ sessionLock, suspend }: VaultStatus['lockWatch']) {
  return sessionLock === suspend
    ? registration('screen lock and sleep', sessionLock)
    : `${registration('screen lock', sessionLock)} ${registration('sleep', suspend)}`;
}

function ExportForm({ close }: { close: () => void }) {
  const [password, setPassword] = useState('');
  const [repeat, setRepeat] = useState('');
  const [failure, setFailure] = useState('');
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!password) return;
    if (password !== repeat) return setFailure('The two passwords are different.');
    setFailure('');
    try {
      const count = await api.exportVault(password);
      if (count === null) return;
      announce(`${count} ${count === 1 ? 'item' : 'items'} exported`);
      close();
    } catch (error) {
      setFailure(
        errorCode(error) === 'file-not-written'
          ? 'The export was not saved. Obsidian could not write the file there. Choose another location and try again.'
          : errorText(error)
      );
    }
  };
  return (
    <form className="stack stack--12" id="export" onSubmit={submit} noValidate>
      <p className="c-secondary">
        The export is an Obsidian encrypted file that can be imported back into Obsidian. It is protected by the
        password you set here, not by your master password.
      </p>
      <div className="field">
        <label className="field__label" htmlFor="export-password">
          File password
        </label>
        <RevealInput
          id="export-password"
          noun="file password"
          autoFocus
          value={password}
          onChange={event => setPassword(event.target.value)}
        />
        <p className="field__hint">Use a password rated Strong. Several unrelated words work well.</p>
      </div>
      <div className="field">
        <label className="field__label" htmlFor="export-repeat">
          Repeat file password
        </label>
        <input
          id="export-repeat"
          className="input t-secret"
          type="password"
          autoComplete="off"
          value={repeat}
          onChange={event => setRepeat(event.target.value)}
        />
      </div>
      {failure && <FieldError>{failure}</FieldError>}
    </form>
  );
}

function AccountNameForm({
  current,
  close,
  onSaved
}: {
  current: string | null;
  close: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(current ?? '');
  const [error, setError] = useState('');
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    try {
      await api.setAccountName(name.trim());
      close();
      onSaved();
      announce('Name saved');
    } catch (failure) {
      setError(errorText(failure));
    }
  };
  return (
    <form className="name-form" id="account-name-form" onSubmit={submit} noValidate>
      <div className="field">
        <label className="field__label" htmlFor="account-name">
          Name
        </label>
        <input
          id="account-name"
          className="input"
          type="text"
          autoFocus
          autoComplete="off"
          aria-invalid={Boolean(error) || undefined}
          value={name}
          onChange={event => {
            setName(event.target.value);
            setError('');
          }}
        />
        {error && <FieldError>{error}</FieldError>}
      </div>
    </form>
  );
}

export function Settings({
  tab,
  status,
  accountName,
  syncLabel,
  maintenance,
  deletion,
  accountGone,
  deletionBusy,
  onTab,
  onStatus,
  onChanged,
  onLock,
  onAutoLock,
  onSync,
  onImport,
  onOpenBackup,
  onConnect,
  onSignOut,
  onCheckDeletion,
  onCancelDeletion,
  onDeletionChange,
  onAccountGone
}: {
  tab: SettingsTab;
  status: VaultStatus;
  accountName: string | null;
  syncLabel: string;
  maintenance: boolean;
  deletion: AccountDeletionStatus | null;
  accountGone: boolean;
  deletionBusy: boolean;
  onTab: (tab: SettingsTab) => void;
  onStatus: () => void;
  onChanged: () => void;
  onLock: () => void;
  onAutoLock: (minutes: number) => void;
  onSync: () => void;
  onImport: () => void;
  onOpenBackup: () => void;
  onConnect: () => void;
  onSignOut: () => void;
  onCheckDeletion: () => void;
  onCancelDeletion: () => void;
  onDeletionChange: (next: AccountDeletionStatus) => void;
  onAccountGone: () => void;
}) {
  const deviceOn = status.deviceUnlock === 'on';
  const [deleting, setDeleting] = useState(false);
  return (
    <div className={tab === 'appearance' ? 'page page--wide settings' : 'page settings settings-security'}>
      <header className="page__head">
        <h1 className="t-heading" tabIndex={-1}>
          Settings
        </h1>
        <nav className="page__nav" aria-label="Settings sections">
          {(
            [
              ['Security', 'security'],
              ['Appearance', 'appearance']
            ] as const
          ).map(([name, id]) => (
            <a
              key={id}
              href={`#${id}`}
              aria-current={id === tab ? 'page' : undefined}
              onClick={event => {
                event.preventDefault();
                onTab(id);
              }}
            >
              {name}
            </a>
          ))}
        </nav>
      </header>
      {tab === 'appearance' ? (
        <>
          <ThemePicker />
          <p className="c-secondary t-body-sm">
            Appearance is saved on this device and is not synced. The lock screen uses it too, so it is kept outside
            your vault.
          </p>
        </>
      ) : (
        <div>
          <h2 className="section-head">Lock</h2>
          <div className="setting">
            <Icon name="action.lock" size={20} />
            <div className="setting__body">
              <span className="setting__title" id="auto-lock-label">
                Lock after inactivity
              </span>
              <span className="setting__desc" id="auto-lock-description">
                {onWindows()
                  ? windowsLockDescription(status.lockWatch)
                  : 'Obsidian also locks when the screen locks or the computer goes to sleep, if your system reports it. Lock the screen once and see if Obsidian locks too.'}
              </span>
            </div>
            <span className="setting__select">
              <select
                className="input"
                aria-labelledby="auto-lock-label"
                aria-describedby="auto-lock-description"
                value={status.autoLockMinutes}
                onChange={event => onAutoLock(Number(event.target.value))}
              >
                {AUTO_LOCK.map(minutes => (
                  <option key={minutes} value={minutes}>
                    {minutes === 60 ? '1 hour' : minutes === 1 ? '1 minute' : `${minutes} minutes`}
                  </option>
                ))}
              </select>
              <Icon name="chevron.down" />
            </span>
          </div>
          {(deviceOn || status.deviceUnlock === 'off') && (
            <DeviceUnlock status={status} onStatus={onStatus} onLock={onLock} />
          )}
          <h2 className="section-head">This device</h2>
          <div className="setting">
            <Icon name="key.keyboard" size={20} />
            <div className="setting__body">
              <span className="setting__title">Secret Key</span>
              <span className="setting__desc">
                {status.protection === 'none'
                  ? deviceOn
                    ? 'You may need this key from your recovery kit when you unlock with your master password.'
                    : 'You may need to enter this key from your recovery kit the next time you unlock.'
                  : status.protection === 'file'
                    ? deviceOn
                      ? 'The Secret Key is kept in a file on this device.'
                      : onWindows()
                        ? 'The Secret Key is kept in a file in your Windows profile. On this device your vault is protected by your master password only.'
                        : 'The Secret Key is kept in a file on this device. Your vault is protected by your master password only.'
                    : status.protection === 'dpapi'
                      ? 'Sealed by Windows for your account, so a copy of the file alone does not reveal it. Programs running as you can open it, and so can an administrator of this device or its domain.'
                      : 'Kept in this device’s keystore.'}
              </span>
            </div>
            {status.protection === 'file' && !deviceOn && <Status kind="neutral" label="Password only" badge />}
            {status.protection === 'none' && <Status kind="warning" label="Save failed" badge />}
          </div>
          {/\bLinux\b/.test(navigator.userAgent) && !/Android/.test(navigator.userAgent) && <OpenObsidianShortcut />}
          <h2 className="section-head">Account</h2>
          {status.server && (accountGone || deletion?.dueAt != null || deletion?.pending != null) && (
            <AccountDeletionBanner
              server={status.server}
              account={status.account}
              deletion={deletion}
              accountGone={accountGone}
              busy={deletionBusy}
              onKeepAccount={onCancelDeletion}
              onCheckAgain={onCheckDeletion}
              onLock={onLock}
              onSignOut={onSignOut}
            />
          )}
          <div className="setting">
            <Icon name="item.identity" size={20} />
            <div className="setting__body">
              <span className="setting__title">Name</span>
              {accountName && <span className="setting__desc">{accountName}</span>}
            </div>
            <button
              type="button"
              className="btn"
              aria-label="Change name"
              onClick={() =>
                openDialog({
                  title: 'Change name',
                  body: close => <AccountNameForm current={accountName} close={close} onSaved={onChanged} />,
                  actions: () => (
                    <button type="submit" form="account-name-form" className="btn btn--primary copy-key">
                      <Icon name="action.confirm" size={20} />
                      Save
                    </button>
                  )
                })
              }
            >
              Change
            </button>
          </div>
          <div className="setting">
            <Icon
              name={maintenance || accountGone ? 'status.warning' : status.server ? 'state.synced' : 'device.laptop'}
              size={20}
            />
            <div className="setting__body">
              <span className="setting__title">{status.server ? serverHost(status.server) : 'This device only'}</span>
              <span className="setting__desc">
                {status.server ? syncLabel : 'Items stay on this device and are not synced.'}
              </span>
            </div>
            {status.server ? (
              !accountGone && (
                <button type="button" className="btn" onClick={onSync}>
                  Sync now
                </button>
              )
            ) : (
              <button type="button" className="btn" onClick={onConnect}>
                Connect to a server
              </button>
            )}
          </div>
          {status.account && (
            <div className="setting">
              <Icon name="field.username" size={20} />
              <div className="setting__body">
                <span className="setting__title">Account ID</span>
                <span className="setting__desc t-code">{groupAccountId(status.account).join(' ')}</span>
                <span className="setting__desc">
                  Needed with your master password and your Secret Key to sign in on another device.
                </span>
              </div>
              <button
                type="button"
                className="btn"
                onClick={async () => {
                  await api.copyText(status.account ?? '');
                  announce('Account ID copied');
                }}
              >
                Copy
              </button>
            </div>
          )}
          {status.server && (
            <div className="setting">
              <Icon name="action.sign-out" size={20} />
              <div className="setting__body">
                <span className="setting__title">Sign out of this device</span>
                <span className="setting__desc">You’ll need your recovery kit to sign in again.</span>
              </div>
              <button type="button" className="btn setting__danger" onClick={onSignOut}>
                Sign out
              </button>
            </div>
          )}
          {status.server && !accountGone && deletion?.dueAt == null && (
            <div className="setting">
              <Icon name="action.delete" size={20} />
              <div className="setting__body">
                <span className="setting__title">Delete account</span>
                <span className="setting__desc">
                  Delete your account and vault from {serverHost(status.server)} after 7 days.
                </span>
              </div>
              <button
                type="button"
                className="btn setting__danger"
                aria-label="Delete account"
                onClick={() => setDeleting(true)}
              >
                Delete
              </button>
            </div>
          )}
          {deleting && status.server && (
            <DeleteAccountDialog
              status={status}
              initial={deletion}
              onChange={onDeletionChange}
              onAccountGone={onAccountGone}
              onLock={onLock}
              onClosed={() => setDeleting(false)}
            />
          )}
          <h2 className="section-head">Import and export</h2>
          <div className="setting">
            <Icon name="action.import" size={20} />
            <div className="setting__body">
              <span className="setting__title">Import items</span>
              <span className="setting__desc">
                From Bitwarden, Proton Pass, a CSV file or an Obsidian export. The file is read on this device.
              </span>
            </div>
            <button type="button" className="btn" onClick={onImport}>
              Import
            </button>
          </div>
          <div className="setting">
            <Icon name="nav.backup" size={20} />
            <div className="setting__body">
              <span className="setting__title">Encrypted backup</span>
              <span className="setting__desc">Save a copy of your own vaults, including Trash.</span>
            </div>
            <button
              type="button"
              className="btn"
              aria-label="Save an encrypted backup"
              onClick={() => saveBackup(status.account, onLock)}
            >
              Save
            </button>
          </div>
          <div className="setting">
            <Icon name="nav.backup" size={20} />
            <div className="setting__body">
              <span className="setting__title">Open an encrypted backup</span>
              <span className="setting__desc">
                Review what this backup would add. Your existing items stay as they are.
              </span>
            </div>
            <button
              type="button"
              className="btn"
              id="open-backup"
              aria-label="Open an encrypted backup"
              onClick={onOpenBackup}
            >
              Open
            </button>
          </div>
          <div className="setting">
            <Icon name="action.download" size={20} />
            <div className="setting__body">
              <span className="setting__title">Export your vault</span>
              <span className="setting__desc">An encrypted file that can be imported back into Obsidian.</span>
            </div>
            <button
              type="button"
              className="btn"
              onClick={() =>
                openDialog({
                  title: 'Export your vault',
                  body: close => <ExportForm close={close} />,
                  actions: close => (
                    <>
                      <button type="button" className="btn" onClick={close}>
                        Cancel
                      </button>
                      <button type="submit" form="export" className="btn btn--primary">
                        <Icon name="action.download" />
                        Export encrypted file
                      </button>
                    </>
                  )
                })
              }
            >
              Export
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
