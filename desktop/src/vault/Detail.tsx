import { useEffect, useState } from 'react';
import { api, errorText, type FieldView, type Detail as ItemDetail, type ItemSummary, type VaultView } from '../api';
import { CopyButton, Totp } from '../kit/controls';
import { announce, openDialog } from '../kit/overlay';
import { Icon, Secret, Status, Strength } from '../kit/visual';
import { type Finding, findingSummary, isFair, label, severity } from '../security/model';
import { fieldLabel, formatDate, typeOf, versionText } from './model';
import { ItemTile } from './Row';
import { VaultTile } from './VaultTile';

function UrlValue({ value }: { value: string }) {
  try {
    const url = new URL(value);
    return (
      <span className="ident">
        <span className="url__rest">{`${url.protocol}//`}</span>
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
        {field.strength !== null && <Strength score={field.strength} />}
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
          <Icon name={value === null ? 'action.reveal' : 'action.conceal'} />
        </button>
        <CopyButton label={`Copy ${noun}`} what={label} tip="top-end" copy={() => api.copy(handle, field.name)} />
      </dd>
    </>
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
      copy={() => api.copy(detail.handle, field.name)}
    />
  );
  if (field.kind === 'totp') {
    return (
      <div className="field-row">
        <dt className="field-row__label">{label}</dt>
        <dd className="field-row__value">
          <Totp handle={detail.handle} />
        </dd>
        <dd className="field-row__actions">{copy}</dd>
      </div>
    );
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
            <Icon name="action.open" />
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
      <header className="detail__head">
        <ItemTile item={detail} size={40} />
        <div className="detail__titles">
          <h2 className="t-heading">{detail.title}</h2>
          <div className="detail__meta">
            {vault && (
              <span>
                <VaultTile vault={vault} />
                {vault.name}
              </span>
            )}
            <span>{type.label}</span>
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
                  aria-label="Favourite"
                  aria-pressed={detail.favourite}
                  data-tip=""
                  onClick={onFavourite}
                >
                  <Icon name="action.favourite" className="icon--fillable" />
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
                    <Icon name="action.share-link" />
                  </button>
                )}
                <button type="button" className="btn" onClick={onEdit}>
                  <Icon name="action.edit" />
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
              <Icon name="action.more" />
            </button>
          </div>
        )}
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
            <span>Modified {formatDate(detail.updated)}</span>
            <span>Created {formatDate(detail.created, false)}</span>
            <button
              type="button"
              className="btn btn--quiet"
              aria-haspopup="dialog"
              onClick={() => void showHistory(detail)}
            >
              <Icon name="action.history" size={14} />
              History · {plural(detail.versions)}
            </button>
          </footer>
        </div>
      </div>
    </>
  );
}
