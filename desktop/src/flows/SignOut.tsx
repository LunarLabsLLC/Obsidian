import { useState } from 'react';
import { api, errorCode, errorText, groupAccountId } from '../api';
import { openDialog, watchClosing } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';

export function unsyncedLine(pending: number | null) {
  if (pending === null)
    return 'Changes made here since the last sync are removed too. Unlock and sync first to keep them.';
  if (pending === 0) return null;
  return pending === 1
    ? '1 change on this device has not synced yet and is removed too.'
    : `${pending} changes on this device have not synced yet and are removed too.`;
}

function SignOut({
  unsynced,
  account,
  stuck,
  close,
  onSignedOut,
  onStuck,
  onPending
}: {
  unsynced: string | null;
  account: string | null;
  stuck: boolean;
  close: () => void;
  onSignedOut: () => void;
  onStuck: () => void;
  onPending?: (pending: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState({ count: 0, stuck, text: '' });
  const signOut = async () => {
    if (busy) return;
    setBusy(true);
    onPending?.(true);
    try {
      await api.signOut();
      onSignedOut();
    } catch (error) {
      const unfinished = errorCode(error) === 'sign-out-unfinished';
      setFailure(last => ({
        count: last.count + 1,
        stuck: last.stuck || unfinished,
        text: unfinished ? '' : errorText(error)
      }));
      if (unfinished) onStuck();
      else onPending?.(false);
      setBusy(false);
    }
  };
  return (
    <>
      <div className="dialog__body stack stack--16">
        <div className="stack stack--8">
          <p>Your vault and your Secret Key are removed from this device.</p>
          {unsynced && <p>{unsynced}</p>}
          {account && (
            <p className="c-secondary">
              Account ID <span className="t-code">{groupAccountId(account).join(' ')}</span>
            </p>
          )}
          <p className="c-secondary">
            Signing in here again needs your Account ID and Secret Key from your recovery kit, and your master password.
            Your account and your other devices are not affected.
          </p>
        </div>
        {(failure.stuck || failure.text) && (
          <div key={failure.count} className="banner status--danger" role="alert">
            <Icon name="status.danger" />
            <span>
              {failure.text || (
                <>
                  <strong>Sign-out did not finish.</strong> Your vault is still on this device and is now locked. Try
                  again.
                </>
              )}
            </span>
          </div>
        )}
      </div>
      <div className="dialog__foot">
        <button type="button" className="btn" data-autofocus onClick={close}>
          Cancel
        </button>
        <button type="button" className="btn btn--primary" aria-busy={busy} onClick={signOut}>
          {busy && <Spinner />}
          {failure.stuck ? 'Try again' : 'Sign out'}
        </button>
      </div>
    </>
  );
}

export async function confirmSignOut(
  onSignedOut: () => void,
  onLocked?: () => void,
  onPending?: (pending: boolean) => void
) {
  const closed = watchClosing();
  const pending = await api.unsyncedChanges().catch(() => null);
  const unsynced = unsyncedLine(pending);
  const account = await api
    .status()
    .then(status => status.account)
    .catch(() => null);
  let stuck = false;
  let open = false;
  const show = () => {
    open = true;
    openDialog({
      title: 'Sign out of this device?',
      content: close => (
        <SignOut
          unsynced={unsynced}
          account={account}
          stuck={stuck}
          close={close}
          onPending={onPending}
          onSignedOut={() => {
            stuck = false;
            onSignedOut();
          }}
          onStuck={() => {
            stuck = true;
            onLocked?.();
            if (!open) show();
          }}
        />
      ),
      onClose: () => {
        open = false;
        if (stuck) onLocked?.();
      }
    });
  };
  if (!closed()) show();
}
