import { api, errorText, groupAccountId } from '../api';
import { announce, openDialog } from '../kit/overlay';

export function unsyncedLine(pending: number | null) {
  if (pending === null)
    return 'Changes made here since the last sync are removed too. Unlock and sync first to keep them.';
  if (pending === 0) return null;
  return pending === 1
    ? '1 change on this device has not synced yet and is removed too.'
    : `${pending} changes on this device have not synced yet and are removed too.`;
}

export async function confirmSignOut(onSignedOut: () => void) {
  const pending = await api.unsyncedChanges().catch(() => null);
  const unsynced = unsyncedLine(pending);
  const account = await api
    .status()
    .then(status => status.account)
    .catch(() => null);
  openDialog({
    title: 'Sign out of this device?',
    body: () => (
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
    ),
    actions: close => (
      <>
        <button type="button" className="btn" data-autofocus onClick={close}>
          Cancel
        </button>
        <button
          type="button"
          className="btn btn--primary"
          onClick={async () => {
            close();
            try {
              await api.signOut();
              onSignedOut();
            } catch (error) {
              announce(errorText(error));
            }
          }}
        >
          Sign out
        </button>
      </>
    )
  });
}
