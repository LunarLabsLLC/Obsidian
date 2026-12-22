import { useEffect, useRef, useState } from 'react';
import { api, type ErrorCode, errorCode } from '../api';
import { DialogBody, openDialog } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';

type Account = string | null;

const TITLE = 'Save an encrypted backup';
export const EXCLUDED = 'Not in it: shared vaults and files attached to items.';
export const EXCLUDED_ACCESS = 'Shares, organizations and emergency access won’t come back.';

const FACTS = [
  ['status.warning', 'Anyone with this file and its Recovery Key can read it.', 'Keep them in different places.'],
  ['action.close', EXCLUDED, EXCLUDED_ACCESS],
  [
    'nav.recovery',
    'Your current Recovery Key opens this file.',
    'If your key changes, keep the old one for this backup.'
  ],
  ['field.date', 'This copy won’t update itself.', 'Items you permanently delete later stay in this file.']
] as const;

const FAILURES: Partial<Record<ErrorCode, string>> = {
  invalid: 'Choose a name that doesn’t identify this account.',
  'file-not-written': 'Couldn’t save the file here.',
  'recovery-key-unconfirmed': 'Save and check your Recovery Key first.',
  'recovery-key-unconfirmed-elsewhere':
    'Confirm the new Recovery Key on the device that replaced it, then sync both devices before saving a backup.',
  'no-recovery-key': 'This vault has no Recovery Key. It can’t make an encrypted backup.'
};

const UNCONFIRMED = new Set<ErrorCode>(['recovery-key-unconfirmed', 'recovery-key-unconfirmed-elsewhere']);

let outcome: { account: Account; show: () => void } | null = null;
let viewer: { account: Account } | null = null;

function deliver() {
  if (!outcome || !viewer) return;
  const { account, show } = outcome;
  outcome = null;
  if (account === viewer.account) show();
}

export function receiveBackupOutcome(account: Account) {
  viewer = { account };
  deliver();
  return () => {
    viewer = null;
  };
}

export function holdOutcome(account: Account, show: () => void) {
  const held = { account, show };
  outcome = held;
  return () => {
    if (outcome === held) outcome = null;
  };
}

function report(account: Account, show: () => void) {
  holdOutcome(account, show);
  deliver();
}

export function useSlow(busy: boolean) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    if (!busy) return;
    const timer = setTimeout(() => setSlow(true), 8000);
    return () => {
      clearTimeout(timer);
      setSlow(false);
    };
  }, [busy]);
  return slow;
}

function showSaved(name: string) {
  openDialog({
    title: 'Backup saved',
    wide: true,
    body: () => (
      <div className="stack stack--12">
        <p className="t-code backup-name">{name}</p>
        <p>Keep a copy somewhere you can reach if you lose this device.</p>
        <p className="c-secondary">{EXCLUDED}</p>
      </div>
    ),
    actions: close => (
      <button type="button" className="btn btn--primary" data-autofocus onClick={close}>
        Done
      </button>
    )
  });
}

function SaveBackup({
  account,
  onLock,
  failed,
  close
}: {
  account: Account;
  onLock: () => void;
  failed: ErrorCode | null;
  close: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const slow = useSlow(busy);
  const [failure, setFailure] = useState(failed);
  const cancel = useRef<HTMLButtonElement>(null);
  const unconfirmed = failure !== null && UNCONFIRMED.has(failure);
  const keyless = failure === 'no-recovery-key';

  const save = async () => {
    if (busy) return;
    setBusy(true);
    setFailure(null);
    try {
      const name = await api.saveBackup();
      if (name === null) return;
      close();
      report(account, () => showSaved(name));
    } catch (error) {
      const code = errorCode(error);
      if (!cancel.current?.closest('dialog')?.open) {
        if (code !== 'locked') report(account, () => saveBackup(account, onLock, code));
        return;
      }
      if (code === 'locked') return onLock();
      if (UNCONFIRMED.has(code) || code === 'no-recovery-key') cancel.current?.focus();
      setFailure(code);
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <DialogBody title={TITLE} className="stack stack--16">
        {failure && (
          <div className={`banner status--${unconfirmed || keyless ? 'warning' : 'danger'}`} role="alert">
            <Icon name={unconfirmed || keyless ? 'status.warning' : 'status.danger'} />
            <span>{FAILURES[failure] ?? 'Couldn’t make the backup. Try again.'}</span>
          </div>
        )}
        <p>Save a copy of your own vaults, including Trash.</p>
        <ul className="def-list">
          {FACTS.map(([icon, title, text]) => (
            <li key={icon} className={icon === 'status.warning' ? 'status--warning' : undefined}>
              <Icon name={icon} />
              <div>
                <strong>{title}</strong>
                <span>{text}</span>
              </div>
            </li>
          ))}
        </ul>
        {slow && (
          <p className="c-secondary t-body-sm" role="status">
            Still working. Keep Obsidian open.
          </p>
        )}
      </DialogBody>
      <div className="dialog__foot">
        <button ref={cancel} type="button" className="btn" onClick={close}>
          Cancel
        </button>
        {!keyless && (
          <button
            type="button"
            className="btn btn--primary"
            data-autofocus
            disabled={unconfirmed}
            aria-busy={busy}
            onClick={save}
          >
            {busy && <Spinner />}
            {busy ? 'Making backup…' : failure === 'file-not-written' ? 'Choose another location' : 'Save backup'}
          </button>
        )}
      </div>
    </>
  );
}

export function saveBackup(account: Account, onLock: () => void, failed: ErrorCode | null = null) {
  openDialog({
    title: TITLE,
    wide: true,
    content: close => <SaveBackup account={account} onLock={onLock} failed={failed} close={close} />
  });
}
