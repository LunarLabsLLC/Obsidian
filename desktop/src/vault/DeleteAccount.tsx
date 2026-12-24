import { type FormEvent, useEffect, useRef, useState } from 'react';
import { type AccountDeletionStatus, api, errorCode, errorText, serverHost, type Status as VaultStatus } from '../api';
import { Field, FieldError, RevealInput } from '../kit/controls';
import { announce, DialogBody, DialogView } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';
import { saveBackup } from './SaveBackup';

const DAY_SECS = 86_400;

export function formatDeletionDate(unixSecs: number) {
  return new Intl.DateTimeFormat('en-GB', {
    day: 'numeric',
    month: 'short',
    year: 'numeric',
    timeZone: 'UTC'
  }).format(new Date(unixSecs * 1000));
}

function scheduleFailureText(error: unknown) {
  switch (errorCode(error)) {
    case 'wrong-password':
      return 'That master password did not match. Try again.';
    case 'needs-secret-key':
    case 'bad-secret-key':
      return 'Lock the vault and unlock with your master password and the Secret Key from your recovery kit.';
    case 'unreachable':
      return 'Could not reach the server. Check your connection and try again.';
    case 'sync-unavailable':
      return 'The server is temporarily unavailable. Try again in a moment.';
    case 'invalid':
      return errorText(error);
    default:
      return 'Could not request account deletion. Try again.';
  }
}

export function AccountDeletionBanner({
  server,
  account,
  deletion,
  accountGone,
  busy,
  onKeepAccount,
  onCheckAgain,
  onLater,
  onLock,
  onSignOut
}: {
  server: string;
  account: string | null;
  deletion: AccountDeletionStatus | null;
  accountGone: boolean;
  busy: boolean;
  onKeepAccount: () => void;
  onCheckAgain: () => void;
  onLater?: () => void;
  onLock: () => void;
  onSignOut: () => void;
}) {
  const host = serverHost(server);
  if (accountGone) {
    return (
      <div className="banner status--danger" role="alert">
        <Icon name="status.danger" />
        <div className="maintenance-notice grow">
          <strong>This account was deleted on {host}.</strong>
          <div>Your vault stays on this device until you sign out. Save an encrypted backup before signing out.</div>
          <div className="cluster deletion-banner__actions">
            <button type="button" className="btn" onClick={() => saveBackup(account, onLock)}>
              Save an encrypted backup
            </button>
            <button type="button" className="btn setting__danger" onClick={onSignOut}>
              Sign out
            </button>
          </div>
        </div>
      </div>
    );
  }
  if (deletion?.pending) {
    const verb = deletion.pending.action === 'schedule' ? 'delete' : 'keep';
    return (
      <div className="banner status--warning" role="status">
        <Icon name="status.warning" />
        <div className="maintenance-notice grow">
          <strong>Account deletion status unknown</strong>
          <div>
            Obsidian could not confirm whether your request to {verb} your account reached {host}. Nothing is assumed
            until the server answers.
          </div>
          <div className="cluster deletion-banner__actions">
            <button type="button" className="btn" disabled={busy} aria-busy={busy} onClick={onCheckAgain}>
              {busy && <Spinner />}
              Check again
            </button>
            {deletion.pending.action === 'schedule' && (
              <button type="button" className="btn" disabled={busy} onClick={onKeepAccount}>
                Keep the account
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }
  if (deletion?.dueAt != null) {
    return (
      <div className="banner status--warning" role="status">
        <Icon name="status.warning" />
        <div className="maintenance-notice grow">
          <strong>Your Obsidian account is set to be deleted on {formatDeletionDate(deletion.dueAt)}.</strong>
          <div>
            Your vault is deleted from {host} then.
            {deletion.blockingOrgs.length > 0 &&
              ' Deletion waits while you are the only owner of an organization with other members.'}
          </div>
          <div className="cluster deletion-banner__actions">
            <button type="button" className="btn" disabled={busy} aria-busy={busy} onClick={onKeepAccount}>
              {busy && <Spinner />}
              Keep the account
            </button>
            {onLater && (
              <button type="button" className="btn btn--ghost" disabled={busy} onClick={onLater}>
                Later
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }
  return null;
}

export function DeleteAccountDialog({
  status,
  initial,
  onChange,
  onAccountGone,
  onLock,
  onClosed
}: {
  status: VaultStatus;
  initial: AccountDeletionStatus | null;
  onChange: (next: AccountDeletionStatus) => void;
  onAccountGone: () => void;
  onLock: () => void;
  onClosed: () => void;
}) {
  const host = status.server ? serverHost(status.server) : '';
  const [view, setView] = useState<AccountDeletionStatus | null>(initial);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState('');
  const [password, setPassword] = useState('');
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const holder = useRef<{ el: HTMLDialogElement | null }>({ el: null });
  const close = () => holder.current.el?.close();

  const refresh = async () => {
    setLoading(true);
    setLoadError('');
    try {
      const next = await api.accountDeletionStatus();
      if (!holder.current.el?.open) return;
      if (next) {
        setView(next);
        onChange(next);
      }
    } catch (error) {
      if (!holder.current.el?.open) return;
      const code = errorCode(error);
      if (code === 'locked') return onLock();
      if (code === 'account-gone') {
        onAccountGone();
        close();
        return;
      }
      setLoadError(
        code === 'unreachable' ? `Could not reach ${host}. Check your connection and try again.` : errorText(error)
      );
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void refresh();
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (!password) {
      setFailure('Enter your master password.');
      input.current?.focus();
      return;
    }
    setBusy(true);
    setFailure('');
    try {
      const next = await api.scheduleAccountDeletion(password);
      if (!holder.current.el?.open) return;
      setView(next);
      onChange(next);
      if (next.dueAt != null) {
        announce(`Account set to be deleted on ${formatDeletionDate(next.dueAt)}`);
        close();
      }
    } catch (error) {
      if (!holder.current.el?.open) return;
      const code = errorCode(error);
      if (code === 'locked') return onLock();
      if (code === 'account-gone') {
        onAccountGone();
        close();
        return;
      }
      setFailure(scheduleFailureText(error));
      input.current?.focus();
    } finally {
      setBusy(false);
      setPassword('');
    }
  };

  const keepAccount = async () => {
    if (busy) return;
    setBusy(true);
    setFailure('');
    try {
      const next = await api.cancelAccountDeletion();
      if (!holder.current.el?.open) return;
      setView(next);
      onChange(next);
      if (!next.pending && next.dueAt == null) {
        announce('Your account stays');
        close();
      }
    } catch (error) {
      if (!holder.current.el?.open) return;
      const code = errorCode(error);
      if (code === 'locked') return onLock();
      if (code === 'account-gone') {
        onAccountGone();
        close();
        return;
      }
      setFailure(errorText(error));
    } finally {
      setBusy(false);
    }
  };

  const blocking = view?.blockingOrgs ?? [];
  const pending = view?.pending ?? null;
  const scheduled = view?.dueAt ?? null;
  const resolved = view?.resolved ?? null;
  const targetDate = formatDeletionDate(Math.floor(Date.now() / 1000) + 7 * DAY_SECS);

  const title = loading
    ? 'Delete your account?'
    : loadError
      ? 'Delete your account?'
      : pending
        ? 'Account deletion status unknown'
        : scheduled != null
          ? 'Account set to be deleted'
          : blocking.length > 0
            ? 'You cannot delete your account yet'
            : 'Delete your account?';

  const resolutionNote =
    resolved?.outcome === 'expired'
      ? 'Your previous deletion request expired before it ran. Nothing changed. Enter your master password to request it again.'
      : resolved?.outcome === 'superseded'
        ? 'Your previous deletion request was stopped by a cancellation. Your account stays.'
        : resolved?.outcome === 'missing'
          ? 'The receipt for your previous deletion request is no longer on the server. Confirm below if you still want to delete your account.'
          : null;

  return (
    <DialogView
      holder={holder.current}
      title={title}
      wide
      onDismiss={() => {
        if (!busy) close();
      }}
      onClosed={onClosed}
      content={
        loading ? (
          <>
            <DialogBody title={title} className="stack stack--16">
              <div className="cluster">
                <Spinner />
                <span className="c-secondary">Checking account status…</span>
              </div>
            </DialogBody>
            <div className="dialog__foot">
              <button type="button" className="btn" onClick={close}>
                Cancel
              </button>
            </div>
          </>
        ) : loadError ? (
          <>
            <DialogBody title={title} className="stack stack--16">
              <div className="banner status--danger" role="alert">
                <Icon name="status.danger" />
                <span>{loadError}</span>
              </div>
            </DialogBody>
            <div className="dialog__foot">
              <button type="button" className="btn" onClick={close}>
                Close
              </button>
              <button type="button" className="btn btn--primary" onClick={() => void refresh()}>
                Try again
              </button>
            </div>
          </>
        ) : pending ? (
          <>
            <DialogBody title={title} className="stack stack--16">
              <div className="banner status--warning" role="status">
                <Icon name="status.warning" />
                <span>
                  Obsidian could not confirm whether your request to {pending.action === 'schedule' ? 'delete' : 'keep'}{' '}
                  your account reached {host}. Nothing is assumed until the server answers.
                </span>
              </div>
              {failure && <FieldError>{failure}</FieldError>}
            </DialogBody>
            <div className="dialog__foot">
              <button type="button" className="btn" disabled={busy} onClick={close}>
                Close
              </button>
              {pending.action === 'schedule' && (
                <button type="button" className="btn" disabled={busy} onClick={() => void keepAccount()}>
                  Keep the account
                </button>
              )}
              <button type="button" className="btn btn--primary" disabled={busy} onClick={() => void refresh()}>
                {busy && <Spinner />}
                Check again
              </button>
            </div>
          </>
        ) : scheduled != null ? (
          <>
            <DialogBody title={title} className="stack stack--16">
              <p>
                Your Obsidian account is set to be deleted on {formatDeletionDate(scheduled)}. Your vault is deleted
                from {host} then.
              </p>
              {failure && <FieldError>{failure}</FieldError>}
            </DialogBody>
            <div className="dialog__foot">
              <button type="button" className="btn" disabled={busy} onClick={close}>
                Close
              </button>
              <button
                type="button"
                className="btn btn--primary"
                disabled={busy}
                aria-busy={busy}
                onClick={() => void keepAccount()}
              >
                {busy && <Spinner />}
                Keep the account
              </button>
            </div>
          </>
        ) : blocking.length > 0 ? (
          <>
            <DialogBody title={title} className="stack stack--16">
              <p>
                You are the only owner of {blocking.length === 1 ? 'an organization' : 'organizations'} with other
                members. Make someone else an owner before you delete your account.
              </p>
              <ul className="def-list">
                {blocking.map(org => (
                  <li key={org}>
                    <Icon name="nav.organization" />
                    <div>
                      <strong className="t-code">{org}</strong>
                      <span>Other members have access to its vaults.</span>
                    </div>
                  </li>
                ))}
              </ul>
              <p className="c-secondary">
                If you remove the other members instead, they lose the organization’s shared vaults.
              </p>
            </DialogBody>
            <div className="dialog__foot">
              <button type="button" className="btn btn--primary" data-autofocus onClick={close}>
                Back
              </button>
            </div>
          </>
        ) : (
          <form className="share-dialog-form" id="delete-account" onSubmit={submit} noValidate>
            <DialogBody title={title} className="stack stack--16">
              <p className="c-secondary">
                It is deleted on {targetDate}. Until then, any device that is logged in can stop it.
              </p>
              {resolutionNote && (
                <div className="banner status--warning" role="status">
                  <Icon name="status.warning" />
                  <span>{resolutionNote}</span>
                </div>
              )}
              <ul className="def-list">
                <li>
                  <Icon name="enforce.server" />
                  <div>
                    <strong>Your vault is deleted from {host}</strong>
                    <span>
                      Items, attached files and share links. Each device keeps its copy until you log out there.
                    </span>
                  </div>
                </li>
                <li>
                  <Icon name="state.shared" />
                  <div>
                    <strong>People you share with keep what is on their devices</strong>
                    <span>You leave the vaults and organizations you share.</span>
                  </div>
                </li>
                <li>
                  <Icon name="nav.organization" />
                  <div>
                    <strong>Organizations with no other members are deleted with it</strong>
                    <span>Organizations you own that have no other members are deleted from {host} too.</span>
                  </div>
                </li>
              </ul>
              <div className="deletion-backup">
                <span className="c-secondary t-body-sm">Save an encrypted backup before you delete your account.</span>
                <button
                  type="button"
                  className="btn"
                  disabled={busy}
                  onClick={() => saveBackup(status.account, onLock)}
                >
                  Save an encrypted backup
                </button>
              </div>
              <Field label="Master password" id="delete-account-password">
                <RevealInput
                  id="delete-account-password"
                  noun="master password"
                  inputRef={input}
                  autoComplete="current-password"
                  readOnly={busy}
                  value={password}
                  aria-invalid={failure ? true : undefined}
                  aria-describedby={failure ? 'delete-account-error' : undefined}
                  onChange={event => {
                    setPassword(event.target.value);
                    setFailure('');
                  }}
                />
                {failure && <FieldError id="delete-account-error">{failure}</FieldError>}
              </Field>
            </DialogBody>
            <div className="dialog__foot">
              <button type="button" className="btn" disabled={busy} onClick={close}>
                Keep the account
              </button>
              <button type="submit" className="btn btn--danger" disabled={busy} aria-busy={busy}>
                {busy && <Spinner />}
                Delete account
              </button>
            </div>
          </form>
        )
      }
    />
  );
}
