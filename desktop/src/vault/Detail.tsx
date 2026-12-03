import { useEffect, useState } from 'react';
import { api, type FieldView, type Detail as ItemDetail, type VaultView } from '../api';
import { CopyButton, Totp } from '../kit/controls';
import { announce } from '../kit/overlay';
import { Icon, Secret } from '../kit/visual';
import { fieldLabel, formatDate, typeOf } from './model';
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

function ConcealedValue({ handle, field, label }: { handle: number; field: FieldView; label: string }) {
  const [value, setValue] = useState<string | null>(null);
  const noun = label.toLowerCase();
  const id = `field-${handle}-${field.name}`;
  useEffect(() => setValue(null), [handle, field.name]);
  return (
    <>
      <dd className="field-row__value">
        <Secret value={value} id={id} />
      </dd>
      <dd className="field-row__actions">
        <button
          type="button"
          className="icon-btn"
          aria-label={`${value === null ? 'Show' : 'Hide'} ${noun}`}
          aria-pressed={value !== null}
          aria-controls={id}
          data-tip="top"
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

function FieldRow({ detail, field }: { detail: ItemDetail; field: FieldView }) {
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
      <dd className="field-row__actions">{field.kind !== 'boolean' && field.value !== null && copy}</dd>
    </div>
  );
}

export function DetailView({
  detail,
  vault,
  onEdit,
  onFavourite,
  onMore,
  onRestore,
  onDelete
}: {
  detail: ItemDetail;
  vault: VaultView | undefined;
  onEdit: () => void;
  onFavourite: () => void;
  onMore: (anchor: HTMLElement) => void;
  onRestore: () => void;
  onDelete: () => void;
}) {
  const type = typeOf(detail.kind);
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
          </div>
        </div>
        {detail.trashed ? (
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
        ) : (
          <div className="cluster cluster--4">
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
            <button type="button" className="btn" onClick={onEdit}>
              <Icon name="action.edit" />
              Edit
            </button>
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
          {sections.map(([title, fields], index) => (
            <section key={`${title ?? ''}-${index}`}>
              {title && <h2 className="section-head">{title}</h2>}
              <dl className="fields">
                {fields.map(field => (
                  <FieldRow key={field.name} detail={detail} field={field} />
                ))}
              </dl>
            </section>
          ))}
          <footer className="detail__foot">
            <span>Modified {formatDate(detail.updated)}</span>
            <span>Created {formatDate(detail.created, false)}</span>
            <span>
              {detail.versions} {detail.versions === 1 ? 'version' : 'versions'}
            </span>
          </footer>
        </div>
      </div>
    </>
  );
}
