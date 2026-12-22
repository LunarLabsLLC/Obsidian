import { type FormEvent, type KeyboardEvent, useEffect, useRef, useState } from 'react';
import {
  accountName,
  api,
  type ErrorCode,
  errorCode,
  type PickedBackup,
  type RestoreReview,
  type RestoreSummary
} from '../api';
import { FieldError, regroup } from '../kit/controls';
import { openDialog } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';
import { plural } from '../security/model';
import { EXCLUDED, EXCLUDED_ACCESS, holdOutcome, useSlow } from '../vault/SaveBackup';
import { Head } from './Import';
import { formatRecoveryKey, RECOVERY_KEY_LENGTH } from './SecretKeyField';

type Phase = 'file' | 'key' | 'review' | 'done';
type Busy = 'pick' | 'open' | 'apply' | 'recount' | null;

const UNOPENED = 'Couldn’t open this backup. Choose it again.';
const UNFINISHED = 'Couldn’t finish restoring. Check the vault before trying again.';

const KEY_FAILURES: Partial<Record<ErrorCode, string>> = {
  'recovery-key-mistyped': 'This Recovery Key has a mistyped character. Compare each group with the copy you saved.',
  'backup-unopened': 'This Recovery Key does not open the backup, or the file was changed.'
};

const END_FAILURES: Partial<Record<ErrorCode, string>> = {
  'backup-newer': 'Update Obsidian to open this backup.',
  'vault-limit': 'This backup would exceed the account’s vault limit.',
  'restore-ended': UNOPENED,
  'linked-restore-unavailable': 'Opening a backup isn’t available yet while this vault syncs with a server.'
};

function made({ vaultsCreated, foldersCreated }: RestoreSummary, prefix = '') {
  return [
    vaultsCreated > 0 ? plural(vaultsCreated, `${prefix}vault`) : '',
    foldersCreated > 0 ? plural(foldersCreated, `${prefix}folder`) : ''
  ].filter(Boolean);
}

export function additions(summary: RestoreSummary) {
  return summary.added > 0 ? plural(summary.added, 'item') : made(summary).join(' and ');
}

export function detailLine(summary: RestoreSummary) {
  const { added, addedInTrash } = summary;
  const trash =
    addedInTrash === 0
      ? ''
      : added === 1
        ? 'The item goes to Trash'
        : addedInTrash === added
          ? `All ${added} items go to Trash`
          : `${addedInTrash} of the ${added} items ${addedInTrash === 1 ? 'goes' : 'go'} to Trash`;
  return [...made(summary, 'new '), trash].filter(Boolean).join(' · ');
}

export function unchangedLine(duplicates: number) {
  return duplicates === 1 ? 'The item is already here.' : `All ${duplicates} items are already here.`;
}

const fileSize = (bytes: number) =>
  bytes >= 1048576 ? `${Math.round(bytes / 1048576)} MB` : `${Math.max(1, Math.round(bytes / 1024))} KB`;

function showInterrupted() {
  openDialog({
    title: 'Restore didn’t finish',
    body: () => <p>Check your vault, then reopen the backup to see what’s left.</p>,
    actions: close => (
      <button type="button" className="btn btn--primary" data-autofocus onClick={close}>
        Done
      </button>
    )
  });
}

function Excluded() {
  return (
    <p className="c-secondary">
      <strong>{EXCLUDED}</strong> {EXCLUDED_ACCESS}
    </p>
  );
}

function Review({ review: { summary, addsVaultsToServer } }: { review: RestoreReview }) {
  const detail = detailLine(summary);
  return (
    <>
      <ul className="def-list">
        {summary.destinations.map(destination => (
          <li key={destination.vault}>
            <div className="def-list__line">
              <strong>{destination.name}</strong>
              <span className="tnum">
                {destination.added} to add · {destination.duplicates} already here
              </span>
            </div>
          </li>
        ))}
        {summary.destinations.length > 1 && (
          <li>
            <div className="def-list__line">
              <strong>Total</strong>
              <span className="tnum">
                {summary.added} to add · {summary.duplicates} already here
              </span>
            </div>
          </li>
        )}
      </ul>
      {detail && <p>{detail}</p>}
      <p>Your personal items go into Personal. Other vaults stay separate. Nothing here is removed or overwritten.</p>
      <p>Items you deleted after saving this backup can come back. Items in Trash stay in Trash.</p>
      <Excluded />
      {addsVaultsToServer && <p>Obsidian needs a connection to create these vaults on your server.</p>}
    </>
  );
}

function Result({ summary }: { summary: RestoreSummary }) {
  const created = summary.added > 0 ? made(summary, 'new ').join(' · ') : '';
  return (
    <>
      {created && <p>{created}</p>}
      {summary.duplicates > 0 && (
        <p>
          {plural(summary.duplicates, 'item')} {summary.duplicates === 1 ? 'was' : 'were'} already here.
        </p>
      )}
      {summary.addedInTrash > 0 && (
        <p>
          {summary.addedInTrash} of the added items {summary.addedInTrash === 1 ? 'is' : 'are'} in Trash.
        </p>
      )}
      <p>Items may still list attached files. The files aren’t in this backup.</p>
      <p>Shares, organizations and emergency access of the old account did not come back.</p>
      <Excluded />
    </>
  );
}

export function RestoreBackup({
  page = false,
  onLock,
  onApplying,
  onChanged,
  onCancel,
  onDone
}: {
  page?: boolean;
  onLock: () => void;
  onApplying?: (applying: boolean) => void;
  onChanged?: () => void;
  onCancel: () => void;
  onDone: () => void;
}) {
  const [phase, setPhase] = useState<Phase>('file');
  const [picked, setPicked] = useState<PickedBackup | null>(null);
  const [recoveryKey, setRecoveryKey] = useState('');
  const [destination, setDestination] = useState<{ account: string | null; label: string } | null>(null);
  const [review, setReview] = useState<RestoreReview | null>(null);
  const [changed, setChanged] = useState(false);
  const [result, setResult] = useState<RestoreSummary | null>(null);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState<Busy>(null);
  const alive = useRef(true);
  const form = useRef<HTMLFormElement>(null);
  const keyInput = useRef<HTMLTextAreaElement>(null);
  const notice = useRef<HTMLDivElement>(null);
  const working = busy !== null && busy !== 'pick';
  const slow = useSlow(working);
  const typed = recoveryKey.replace(/-/g, '').length;
  const adding = review ? additions(review.summary) : '';
  const nothing = phase === 'review' && review !== null && !adding;

  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  useEffect(() => {
    if (!picked) return;
    return () => void api.restoreCancel(picked.ticket).catch(() => {});
  }, [picked]);

  useEffect(() => {
    onApplying?.(busy === 'apply');
    return () => onApplying?.(false);
  }, [busy]);

  useEffect(() => {
    if (phase === 'review' && !review) return;
    (keyInput.current ?? notice.current ?? form.current?.querySelector('h1'))?.focus();
  }, [phase, picked, review]);

  const end = (error: unknown, fallback: string) => {
    if (!alive.current) return;
    const code = errorCode(error);
    if (code === 'locked') return onLock();
    setPicked(null);
    setRecoveryKey('');
    setReview(null);
    setFailure(END_FAILURES[code] ?? fallback);
    setPhase('file');
  };

  const pick = async () => {
    if (busy) return;
    setBusy('pick');
    setRecoveryKey('');
    setFailure('');
    try {
      const next = await api.restorePick();
      if (!next) return;
      if (!alive.current) return void api.restoreCancel(next.ticket).catch(() => {});
      setPicked(next);
      setPhase('key');
    } catch (error) {
      end(error, 'Couldn’t read this file. Choose it again.');
    } finally {
      setBusy(null);
    }
  };

  const open = async () => {
    if (!picked || typed < RECOVERY_KEY_LENGTH) return;
    setBusy('open');
    setFailure('');
    try {
      const next = await api.restorePreview(picked.ticket, recoveryKey);
      setRecoveryKey('');
      const status = await api.status();
      setDestination({ account: status.account, label: accountName(status) ?? 'This device only' });
      setChanged(false);
      setReview(next);
      setPhase('review');
    } catch (error) {
      const explained = KEY_FAILURES[errorCode(error)];
      if (!explained) return end(error, UNOPENED);
      setFailure(explained);
      keyInput.current?.focus();
    } finally {
      setBusy(null);
    }
  };

  const recount = async (outdated: boolean) => {
    if (!picked) return;
    setBusy('recount');
    setReview(null);
    setFailure('');
    try {
      const next = await api.restoreRecount(picked.ticket);
      setChanged(outdated);
      setReview(next);
    } catch (error) {
      end(error, UNFINISHED);
    } finally {
      setBusy(null);
    }
  };

  const apply = async () => {
    if (!picked || !destination) return;
    setBusy('apply');
    const settled = holdOutcome(destination.account, showInterrupted);
    try {
      const summary = await api.restoreApply(picked.ticket);
      settled();
      onChanged?.();
      setPicked(null);
      setReview(null);
      setResult(summary);
      setPhase('done');
    } catch (error) {
      const code = errorCode(error);
      if (code !== 'locked') settled();
      if (code === 'restore-outdated') {
        if (alive.current) await recount(true);
        return;
      }
      if (code !== 'locked') onChanged?.();
      if (code !== 'unreachable' && code !== 'sync-unavailable') return end(error, UNFINISHED);
      setReview(null);
      setFailure(
        'Restore didn’t finish. Some vaults may be empty or items may already be here. Reconnect and review again.'
      );
    } finally {
      setBusy(null);
    }
  };

  const leave = () => {
    onCancel();
    requestAnimationFrame(() => document.getElementById('open-backup')?.focus());
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    if (phase === 'file') void pick();
    else if (phase === 'key') void open();
    else if (phase === 'done') onDone();
    else if (!review) void recount(false);
    else if (adding) void apply();
    else leave();
  };

  const dismiss = (event: KeyboardEvent) => {
    if (event.key !== 'Escape' || busy === 'apply') return;
    event.preventDefault();
    if (phase === 'done') onDone();
    else leave();
  };

  const title =
    phase === 'done' && result
      ? additions(result)
        ? `${additions(result)} added`
        : 'Nothing left to add'
      : phase !== 'review'
        ? 'Open an encrypted backup'
        : !nothing
          ? 'Review the backup'
          : review?.summary.duplicates
            ? 'Nothing new in this backup'
            : 'This backup is empty';

  const action =
    busy === 'open'
      ? 'Opening backup…'
      : busy === 'apply'
        ? 'Adding items…'
        : busy === 'recount'
          ? 'Checking your vault…'
          : phase === 'file'
            ? 'Choose a file'
            : phase === 'key'
              ? 'Open backup'
              : phase === 'done' || nothing
                ? 'Done'
                : review
                  ? `Add ${adding}`
                  : 'Review again';

  return (
    <form
      ref={form}
      className={page ? 'page' : 'flow__col flow__col--wide'}
      onSubmit={submit}
      onKeyDown={dismiss}
      noValidate
    >
      <Head page={page} title={title}>
        {phase === 'file' && (
          <p className="c-secondary">Use the backup file and the Recovery Key you had when you saved it.</p>
        )}
        {phase === 'review' && picked && review && destination && (
          <>
            <p className="c-secondary backup-name">
              <span className="t-code">{picked.file}</span> · Saved{' '}
              {new Date(review.created * 1000).toLocaleDateString(undefined, { dateStyle: 'medium' })}
            </p>
            <p className="c-secondary">Destination: {destination.label}</p>
          </>
        )}
      </Head>
      {failure && phase !== 'key' && (
        <div className="banner status--danger" role="alert">
          <Icon name="status.danger" />
          <span>{failure}</span>
        </div>
      )}
      {phase === 'file' && <Excluded />}
      {phase === 'key' && picked && (
        <>
          <div className="cluster cluster--between">
            <p className="backup-name">
              <span className="t-code">{picked.file}</span>{' '}
              <span className="c-secondary">· {fileSize(picked.size)}</span>
            </p>
            <button type="button" className="btn" onClick={pick}>
              Change
            </button>
          </div>
          <div className="field">
            <label className="field__label" htmlFor="backup-key">
              Recovery Key
            </label>
            <textarea
              ref={keyInput}
              id="backup-key"
              className="input key-input key-input--id"
              rows={2}
              autoComplete="off"
              spellCheck={false}
              autoCapitalize="characters"
              aria-describedby={failure ? 'backup-key-hint backup-key-error' : 'backup-key-hint'}
              aria-invalid={failure ? true : undefined}
              readOnly={busy === 'open'}
              value={recoveryKey}
              onChange={event => setRecoveryKey(regroup(event, recoveryKey, formatRecoveryKey))}
              onKeyDown={event => {
                if (event.key !== 'Enter') return;
                event.preventDefault();
                event.currentTarget.form?.requestSubmit();
              }}
            />
            <div className="cluster cluster--between">
              <p className="field__hint" id="backup-key-hint">
                Use the key from the old kit, even if you just saved a new one.
              </p>
              <span className="count">
                {typed} / {RECOVERY_KEY_LENGTH}
              </span>
            </div>
            {failure && <FieldError id="backup-key-error">{failure}</FieldError>}
          </div>
        </>
      )}
      {phase === 'review' && review && (
        <>
          {changed && (
            <div ref={notice} className="banner status--neutral" tabIndex={-1}>
              <Icon name="status.neutral" />
              <span>Your vault changed. Review the new numbers.</span>
            </div>
          )}
          {!nothing && <Review review={review} />}
          {nothing && review.summary.duplicates > 0 && <p>{unchangedLine(review.summary.duplicates)}</p>}
          {nothing && <Excluded />}
        </>
      )}
      {phase === 'done' && result && <Result summary={result} />}
      {slow && (
        <p className="c-secondary t-body-sm" role="status">
          Still working. Keep Obsidian open.
        </p>
      )}
      <div className="cluster">
        {phase !== 'done' && !nothing && (
          <button type="button" className="btn" disabled={busy === 'apply'} onClick={leave}>
            Cancel
          </button>
        )}
        <button
          type="submit"
          className="btn btn--primary"
          disabled={phase === 'key' && typed < RECOVERY_KEY_LENGTH}
          aria-busy={working}
          onClick={event => {
            if (event.detail > 1) event.preventDefault();
          }}
        >
          {working && <Spinner />}
          {action}
        </button>
      </div>
    </form>
  );
}
