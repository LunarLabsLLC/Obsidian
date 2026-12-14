import { type FormEvent, useId, useLayoutEffect, useRef, useState } from 'react';
import { api, errorCode, errorText, type ItemSummary, type ShareCreated } from '../api';
import { CopyButton, Field, FieldError } from '../kit/controls';
import { announce, DialogBody, openDialog } from '../kit/overlay';
import { Icon, Spinner } from '../kit/visual';
import { typeOf } from '../vault/model';
import { ItemTile } from '../vault/Row';

const SHARE_TITLE = 'Share by link';
const SHAREABLE = new Set(['login', 'note', 'document', 'wifi', 'card', 'api-credential']);
const EXPIRIES = [
  [3600, '1 hour'],
  [86400, '1 day'],
  [604800, '7 days'],
  [1209600, '14 days'],
  [2592000, '30 days']
] as const;
const OMITTED = {
  'one-time-code': 'One-time code',
  'card-pin': 'Card PIN',
  other: 'Unsupported fields',
  attachments: 'Attachments'
};

const dateTime = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'long' });
export const shareDate = (seconds: number) => dateTime.format(seconds * 1000);

export function canShare(item: ItemSummary) {
  return !item.trashed && SHAREABLE.has(item.kind);
}

export function shareSheet(items: ItemSummary[], onLock: () => void, item?: ItemSummary, onCreated?: () => void) {
  return openDialog({
    title: SHARE_TITLE,
    content: close => (
      <ShareForm items={items.filter(canShare)} item={item} close={close} onLock={onLock} onCreated={onCreated} />
    )
  });
}

function ShareForm({
  items,
  item,
  close,
  onLock,
  onCreated
}: {
  items: ItemSummary[];
  item?: ItemSummary;
  close: () => void;
  onLock: () => void;
  onCreated?: () => void;
}) {
  const id = useId();
  const [handle, setHandle] = useState('');
  const [expiry, setExpiry] = useState('604800');
  const [customViews, setCustomViews] = useState(false);
  const customExpiry = expiry === 'custom';
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [created, setCreated] = useState<ShareCreated>();
  const result = useRef<HTMLButtonElement>(null);
  const pending = useRef(false);
  const picked = item ?? items.find(candidate => String(candidate.handle) === handle);

  useLayoutEffect(() => {
    if (created) result.current?.focus();
  }, [created]);

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (pending.current) return;
    const dialog = event.currentTarget.closest('dialog');
    const live = () => Boolean(dialog?.isConnected && dialog.open);
    if (!live()) return;
    const fields = new FormData(event.currentTarget);
    const text = String(fields.get('text') ?? '');
    if (!picked && !text.trim()) {
      setError('Enter the text to share.');
      event.currentTarget.querySelector('textarea')?.focus();
      return;
    }
    pending.current = true;
    setBusy(true);
    setError('');
    try {
      const reply = await api.shareCreate(
        picked
          ? {
              kind: 'item',
              handle: picked.handle,
              withOneTimeCode: fields.has('totp'),
              withoutFiles: fields.has('withoutFiles')
            }
          : { kind: 'text', title: String(fields.get('title') ?? '').trim() || null, text },
        {
          lifetimeSecs: Number(fields.get(customExpiry ? 'customExpiry' : 'expiry')),
          viewLimit: Number(fields.get(customViews ? 'customViews' : 'views')) || null,
          passcode: fields.get('access') === 'passcode'
        }
      );
      if (!live()) return;
      setCreated(reply);
      onCreated?.();
      announce('Link created');
    } catch (cause) {
      if (!live()) return;
      if (errorCode(cause) === 'locked') onLock();
      else setError(errorText(cause));
    } finally {
      pending.current = false;
      if (live()) setBusy(false);
    }
  };

  if (created) {
    const { link, url, passcode, leftOut } = created;
    return (
      <>
        <DialogBody title={SHARE_TITLE} className="share">
          <h3 className="t-title">Link created</h3>
          <p className="c-secondary">Copy these values before closing. Shared links keeps only metadata.</p>
          <div className="link-made">
            <span className="field__label">Link</span>
            <div className="link-box">{url}</div>
            <CopyButton
              ref={result}
              label="Copy link"
              what="Link"
              className="btn btn--primary"
              copy={() => api.copyText(url)}
            >
              Copy link
            </CopyButton>
          </div>
          {passcode !== null && (
            <div className="link-made">
              <span className="field__label">Passcode</span>
              <div className="link-box">{passcode}</div>
              <CopyButton label="Copy passcode" what="Passcode" className="btn" copy={() => api.copyText(passcode)}>
                Copy passcode
              </CopyButton>
              <p className="field__hint">Send the passcode separately from the link.</p>
            </div>
          )}
          <ul className="facts">
            <li>
              <Icon name="state.pending" /> <span>Expires {shareDate(link.expires)}</span>
            </li>
            <li>
              <Icon name="action.reveal" />{' '}
              <span>{link.viewLimit === null ? 'No view limit' : `View limit: ${link.viewLimit}`}</span>
            </li>
            <li>
              <Icon name="action.share-link" />{' '}
              <span>{link.passcode ? 'Requires the link and passcode' : 'Anyone with the link can open it'}</span>
            </li>
          </ul>
          {leftOut.length > 0 && (
            <p className="c-secondary">Left out: {leftOut.map(value => OMITTED[value]).join(', ')}.</p>
          )}
        </DialogBody>
        <div className="dialog__foot">
          <button type="button" className="btn" onClick={close}>
            Done
          </button>
        </div>
      </>
    );
  }

  return (
    <form className="share-dialog-form" onSubmit={submit} autoComplete="off">
      <DialogBody title={SHARE_TITLE}>
        <fieldset className="share" disabled={busy}>
          {!item && (
            <Field label="What to share" id={`${id}-source`}>
              <select
                id={`${id}-source`}
                className="input"
                value={handle}
                onChange={event => {
                  setHandle(event.target.value);
                  setError('');
                }}
              >
                <option value="">Standalone text</option>
                {items.map(candidate => (
                  <option key={candidate.handle} value={candidate.handle}>
                    {candidate.title} · {typeOf(candidate.kind).label}
                  </option>
                ))}
              </select>
            </Field>
          )}
          {picked ? (
            <div className="stack stack--8" key={picked.handle}>
              <div className="share__what">
                <ItemTile item={picked} size={40} />
                <div>
                  <strong className="truncate">{picked.title}</strong>
                  <span>{typeOf(picked.kind).label}</span>
                </div>
              </div>
              <p className="field__hint">The link shares a copy of this item as it is now.</p>
              {picked.kind === 'card' && (
                <p className="share__keep share__keep--warning">
                  <Icon name="status.warning" />{' '}
                  <span>The copy can include the card number, expiry and security code. The PIN is left out.</span>
                </p>
              )}
              {picked.copyable.includes('totp') && (
                <label className="option">
                  <input type="checkbox" className="check" name="totp" /> Include the one-time code setup
                </label>
              )}
              <label className="option">
                <input type="checkbox" className="check" name="withoutFiles" /> Leave out any attachments
              </label>
            </div>
          ) : (
            <>
              <Field label="Title (optional)" id={`${id}-title`}>
                <input id={`${id}-title`} name="title" className="input" spellCheck={false} />
              </Field>
              <Field label="Text to share" id={`${id}-text`}>
                <textarea
                  id={`${id}-text`}
                  name="text"
                  className="input share__text"
                  rows={4}
                  spellCheck={false}
                  required
                />
              </Field>
            </>
          )}
          <p className="share__keep">
            <Icon name="status.info" />{' '}
            <span>Recipients can copy or save what they see. Expiry and revocation stop future views.</span>
          </p>
          <div className="share-settings">
            <Field label="Link expires after" id={`${id}-expiry`}>
              <select
                id={`${id}-expiry`}
                name="expiry"
                data-autofocus
                className="input"
                value={expiry}
                onChange={event => setExpiry(event.target.value)}
              >
                {EXPIRIES.map(([seconds, label]) => (
                  <option key={seconds} value={seconds}>
                    {label}
                  </option>
                ))}
                <option value="custom">Custom duration</option>
              </select>
            </Field>
            <Field label="View limit" id={`${id}-views`} hint="Showing the shared content counts as a view.">
              <select
                id={`${id}-views`}
                name="views"
                className="input"
                defaultValue="5"
                onChange={event => setCustomViews(event.target.value === 'custom')}
              >
                <option value="1">1 view</option>
                <option value="5">5 views</option>
                <option value="10">10 views</option>
                <option value="0">No limit</option>
                <option value="custom">Custom limit</option>
              </select>
            </Field>
          </div>
          {customExpiry && (
            <Field label="Duration in seconds" id={`${id}-custom`} hint="3,600–2,592,000 seconds (1 hour to 30 days).">
              <input
                id={`${id}-custom`}
                name="customExpiry"
                className="input"
                type="number"
                min={3600}
                max={2592000}
                step={1}
                required
              />
            </Field>
          )}
          {customViews && (
            <Field label="Maximum views" id={`${id}-custom-views`} hint="1–100 views.">
              <input
                id={`${id}-custom-views`}
                name="customViews"
                className="input"
                type="number"
                min={1}
                max={100}
                step={1}
                required
              />
            </Field>
          )}
          <Field label="Who can open it" id={`${id}-access`}>
            <select id={`${id}-access`} name="access" className="input">
              <option value="link">Anyone with the link</option>
              <option value="passcode">Link and generated passcode</option>
            </select>
          </Field>
        </fieldset>
        {error && <FieldError>{error}</FieldError>}
      </DialogBody>
      <div className="dialog__foot">
        <button type="button" className="btn" onClick={close}>
          {busy ? 'Close' : 'Cancel'}
        </button>
        <button type="submit" className="btn btn--primary" disabled={busy} aria-busy={busy}>
          {busy && <Spinner />}
          {busy ? 'Creating link…' : 'Create link'}
        </button>
      </div>
    </form>
  );
}
