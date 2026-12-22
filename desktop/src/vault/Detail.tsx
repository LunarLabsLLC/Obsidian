import { type ReactNode, useEffect, useState } from 'react';
import { api, errorText, type FieldView, type Detail as ItemDetail, type ItemSummary, type VaultView } from '../api';
import { CopyButton, Totp } from '../kit/controls';
import { announce, openDialog } from '../kit/overlay';
import { Icon, Secret, Status, Strength } from '../kit/visual';
import { type Finding, findingSummary, isFair, label, severity } from '../security/model';
import { fieldLabel, formatDate, typeOf, versionText } from './model';
import { ItemTile } from './Row';
import { vaultIcon } from './VaultTile';

function UrlValue({ value }: { value: string }) {
  try {
    const url = new URL(value);
    return (
      <span className="ident">
        {url.protocol !== 'https:' && <span className="url__rest">{`${url.protocol}//`}</span>}
        {url.host}
        <span className="url__rest">{url.pathname === '/' ? '' : url.pathname + url.search}</span>
      </span>
    );
  } catch {
    return <span className="ident">{value}</span>;
  }
}

const plural = (count: number) => `${count} ${count === 1 ? 'version' : 'versions'}`;

export async function showHistory(item: Pick<ItemSummary, 'handle' | 'title' | 'kind'>) {
  try {
    const versions = await api.history(item.handle);
    openDialog({
      title: 'History',
      body: () => (
        <>
          <p className="c-secondary t-body-sm">
            {item.title} · {plural(versions.length)}
          </p>
          <ol className="history">
            {versions.map((version, index) => (
              <li key={version.saved ?? `oldest-${index}`}>
                <div className="grow stack stack--4">
                  <span className="t-title-sm">{versionText(item.kind, version)}</span>
                  <span className="c-secondary t-body-sm">
                    {version.saved === null ? 'Oldest kept version' : formatDate(version.saved)}
                  </span>
                </div>
                {index === 0 && <span className="chip">Current</span>}
              </li>
            ))}
          </ol>
        </>
      )
    });
  } catch (error) {
    announce(errorText(error));
  }
}

function website(value: string) {
  try {
    const url = new URL(value);
    return /^https?:$/.test(url.protocol) && url.host ? url.host : null;
  } catch {
    return null;
  }
}

function ConcealedValue({ handle, field, label }: { handle: number; field: FieldView; label: string }) {
  const [value, setValue] = useState<string | null>(null);
  const noun = label.toLowerCase();
  const id = `field-${handle}-${field.name}`;
  useEffect(() => setValue(null), [handle, field.name]);
  return (
    <>
      <dd className="field-row__value">
        <Secret value={value} id={id} />
        {field.strength !== null && (value !== null || field.strength < 4) && <Strength score={field.strength} />}
      </dd>
      <dd className="field-row__actions">
        <button
          type="button"
          className="icon-btn"
          aria-label={`${value === null ? 'Show' : 'Hide'} ${noun}`}
          aria-pressed={value !== null}
          aria-controls={id}
          data-tip="top-end"
          onClick={async () => {
            if (value !== null) return setValue(null);
            try {
              setValue(await api.reveal(handle, field.name));
            } catch {
              announce(`${label} could not be shown`);
            }
          }}
        >
          <Icon name={value === null ? 'action.reveal' : 'action.conceal'} size={20} />
        </button>
        {field.name === 'password' ? (
          <CopyButton
            label="Copy password"
            what="Password"
            className="btn btn--primary copy-key"
            copied="Password copied"
            size={20}
            copy={() => api.copy(handle, field.name)}
          >
            Copy password
          </CopyButton>
        ) : (
          <CopyButton
            label={`Copy ${noun}`}
            what={label}
            tip="top-end"
            size={20}
            copy={() => api.copy(handle, field.name)}
          />
        )}
      </dd>
    </>
  );
}

function CodeRow({ handle, label, copy }: { handle: number; label: string; copy: ReactNode }) {
  const [shown, setShown] = useState(false);
  const noun = label.toLowerCase();
  return (
    <div className="field-row">
      <dt className="field-row__label">{label}</dt>
      <dd className="field-row__value">
        {shown ? (
          <Totp handle={handle} />
        ) : (
          <span className="secret secret--masked">
            <span aria-hidden="true">••• •••</span>
            <span className="sr-only">Hidden</span>
          </span>
        )}
      </dd>
      <dd className="field-row__actions">
        <button
          type="button"
          className="icon-btn"
          aria-label={`${shown ? 'Hide' : 'Show'} ${noun}`}
          aria-pressed={shown}
          data-tip="top-end"
          onClick={() => setShown(!shown)}
        >
          <Icon name={shown ? 'action.conceal' : 'action.reveal'} size={20} />
        </button>
        {copy}
      </dd>
    </div>
  );
}

function FieldRow({
  detail,
  field,
  onOpen
}: {
  detail: ItemDetail;
  field: FieldView;
  onOpen: (field: string) => void;
}) {
  const label = fieldLabel(detail.kind, field.name);
  const copy = (
    <CopyButton
      label={`Copy ${label.toLowerCase()}`}
      what={label}
      tip="top-end"
      size={20}
      copy={() => api.copy(detail.handle, field.name)}
    />
  );
  if (field.kind === 'totp') {
    return <CodeRow key={detail.handle} handle={detail.handle} label={label} copy={copy} />;
  }
  if (field.concealed) {
    return (
      <div className="field-row">
        <dt className="field-row__label">{label}</dt>
        <ConcealedValue handle={detail.handle} field={field} label={label} />
      </div>
    );
  }
  const value = field.value ?? '';
  const text = field.kind === 'boolean' ? (value === 'true' ? 'Yes' : 'No') : value;
  const host = field.kind === 'url' ? website(value) : null;
  return (
    <div className="field-row">
      <dt className="field-row__label">{label}</dt>
      <dd className={field.kind === 'multiline' ? 'field-row__value field-row__value--note' : 'field-row__value'}>
        {field.kind === 'url' ? (
          <UrlValue value={value} />
        ) : field.kind === 'multiline' ? (
          value
        ) : (
          <span className="ident">{text}</span>
        )}
      </dd>
      <dd className="field-row__actions">
        {host && (
          <button
            type="button"
            className="icon-btn"
            aria-label={`Open ${host}`}
            data-tip="top-end"
            onClick={() => onOpen(field.name)}
          >
            <Icon name="action.open" size={20} />
          </button>
        )}
        {field.kind !== 'boolean' && field.value !== null && copy}
      </dd>
    </div>
  );
}

export function DetailView({
  detail,
  vault,
  editable,
  findings = [],
  onEdit,
  onFavourite,
  onMore,
  onShare,
  onRestore,
  onDelete,
  onOpen
}: {
  detail: ItemDetail;
  vault: VaultView | undefined;
  editable: boolean;
  findings?: Finding[];
  onEdit: () => void;
  onFavourite: () => void;
  onMore: (anchor: HTMLElement) => void;
  onShare?: () => void;
  onRestore: () => void;
  onDelete: () => void;
  onOpen: (field: string) => void;
}) {
  const type = typeOf(detail.kind);
  const first = detail.trashed ? undefined : findings[0];
  const kind = first && !isFair(first) ? severity(first.check) : 'info';
  const sections: [string | null, FieldView[]][] = [];
  for (const field of detail.fields) {
    if (field.value === null && !field.concealed && field.kind !== 'totp') continue;
    const last = sections[sections.length - 1];
    if (last && last[0] === field.section) last[1].push(field);
    else sections.push([field.section, [field]]);
  }
  return (
    <>
      <header className="detail__head detail__head--item">
        <div className="detail__bar">
          <p className="detail__path">
            {vault && (
              <>
                <Icon name={vaultIcon(vault)} size={20} />
                <span className="truncate">{vault.name}</span>
                <Icon name="chevron.right" size={18} />
              </>
            )}
            <span>{type.label}</span>
          </p>
          {detail.trashed ? (
            editable && (
              <div className="cluster cluster--4">
                <button type="button" className="btn" onClick={onRestore}>
                  <Icon name="action.restore" />
                  Restore
                </button>
                <button type="button" className="btn btn--danger" onClick={onDelete}>
                  <Icon name="action.delete" />
                  Delete forever
                </button>
              </div>
            )
          ) : (
            <div className="cluster cluster--4">
              {editable && (
                <>
                  <button
                    type="button"
                    className="icon-btn"
                    aria-label="Favorite"
                    aria-pressed={detail.favourite}
                    data-tip=""
                    onClick={onFavourite}
                  >
                    <Icon name="action.favourite" size={20} className="icon--fillable" />
                  </button>
                  {onShare && (
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Share by link"
                      aria-haspopup="dialog"
                      data-tip=""
                      onClick={onShare}
                    >
                      <Icon name="action.share-link" size={20} />
                    </button>
                  )}
                  <button type="button" className="btn" onClick={onEdit}>
                    Edit
                  </button>
                </>
              )}
              <button
                type="button"
                className="icon-btn"
                aria-label="More actions"
                aria-haspopup="menu"
                aria-expanded="false"
                data-tip="end"
                onClick={event => onMore(event.currentTarget)}
              >
                <Icon name="action.more" size={20} />
              </button>
            </div>
          )}
        </div>
        <div className="detail__identity">
          <ItemTile item={detail} size={76} />
          <div className="detail__titles">
            <h2>{detail.title}</h2>
            <div className="detail__meta">
              <span className="ident">{detail.host ?? detail.sub}</span>
              {detail.trashed && <span>In trash</span>}
              {first && (
                <Status
                  kind={kind}
                  icon={kind === 'info' ? undefined : `finding.${first.check}`}
                  label={first.check === 'breached' ? 'Password found in a breach list' : label(first)}
                />
              )}
            </div>
          </div>
        </div>
      </header>
      <div className="detail__scroll">
        <div className="detail__col">
          {first && (
            <div className={`banner status--${kind}`} role="note">
              <Icon name={`status.${kind}`} />
              <span>
                <strong>{findingSummary(findings)}</strong>{' '}
                {editable
                  ? `Change it ${first.subject.host ? `on ${first.subject.host}` : 'where it is used'}, then save the new one here with Edit.`
                  : `You can view this item but not edit it. Ask someone who can edit ${first.subject.vaultName || 'this vault'} to change it.`}
              </span>
            </div>
          )}
          {sections.map(([title, fields], index) => (
            <section key={`${title ?? ''}-${index}`}>
              {title && <h2 className="section-head">{title}</h2>}
              <dl className="fields">
                {fields.map(field => (
                  <FieldRow key={field.name} detail={detail} field={field} onOpen={onOpen} />
                ))}
              </dl>
            </section>
          ))}
          <footer className="detail__foot">
            <time title={formatDate(detail.updated)}>
              Modified {new Date(detail.updated * 1000).toLocaleDateString('sv-SE')}
            </time>
            <button
              type="button"
              className="btn btn--quiet"
              aria-haspopup="dialog"
              onClick={() => void showHistory(detail)}
            >
              <Icon name="action.history" size={18} />
              History
            </button>
          </footer>
        </div>
      </div>
    </>
  );
}
