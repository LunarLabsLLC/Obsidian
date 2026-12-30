import { type FormEvent, type ReactNode, useEffect, useId, useLayoutEffect, useRef, useState } from 'react';
import { api, type Detail, errorText, type FieldInput, type FieldView, SCORED_FIELDS, type VaultView } from '../api';
import { Field, FieldError, Generator, RevealInput } from '../kit/controls';
import { announce, openMenu, openPopover } from '../kit/overlay';
import { Icon, MASK, Strength, Tile } from '../kit/visual';
import {
  CUSTOM_KINDS,
  editedValue,
  fieldKey,
  fieldLabel,
  isTemplateField,
  lowerType,
  openedFrom,
  typeOf
} from './model';
import { VaultTile } from './VaultTile';

interface Value {
  kind: string;
  value: string | null;
  opened: string | null;
  concealed: boolean;
  origin?: FieldView;
}

interface Custom extends Value {
  key: number;
  name: string;
}

export type FormMode = { kind: 'new'; type: string; vault: string } | { kind: 'edit'; detail: Detail };

const CONCEALED = new Set(['hidden', 'totp']);
let customSeq = 0;

function Control({
  kind,
  id,
  value,
  existing,
  onChange,
  onReveal,
  label
}: {
  kind: string;
  id: string;
  value: string | null;
  existing: boolean;
  onChange: (value: string) => void;
  onReveal?: () => Promise<boolean>;
  label: string;
}) {
  if (kind === 'multiline') {
    return (
      <textarea
        id={id}
        className="input"
        rows={label === 'Notes' ? 3 : 4}
        value={value ?? ''}
        onChange={event => onChange(event.target.value)}
      />
    );
  }
  if (kind === 'hidden') {
    return (
      <RevealInput
        id={id}
        noun={label.toLowerCase()}
        value={value ?? ''}
        placeholder={existing && value === null ? MASK : undefined}
        onReveal={existing && value === null ? onReveal : undefined}
        onChange={event => onChange(event.target.value)}
      />
    );
  }
  const type = ({ url: 'url', email: 'email', phone: 'tel', date: 'date', number: 'number' } as Record<string, string>)[
    kind
  ];
  return (
    <input
      id={id}
      className="input"
      type={type ?? 'text'}
      placeholder={kind === 'url' ? 'https://' : undefined}
      autoComplete="off"
      spellCheck={false}
      value={value ?? ''}
      onChange={event => onChange(event.target.value)}
    />
  );
}

function Labelled({
  label,
  children,
  hint,
  error
}: {
  label: string;
  children: (id: string) => ReactNode;
  hint?: string;
  error?: string;
}) {
  const id = useId();
  return (
    <Field label={label} id={id} hint={hint} error={error}>
      {children(id)}
    </Field>
  );
}

export function ItemForm({
  mode,
  vaults,
  onSaved,
  onCancel,
  onDirty,
  onSaving
}: {
  mode: FormMode;
  vaults: VaultView[];
  onSaved: (handle: number) => void;
  onCancel: () => void;
  onDirty: (dirty: boolean) => void;
  onSaving: (saving: boolean) => void;
}) {
  const detail = mode.kind === 'edit' ? mode.detail : null;
  const kind = detail ? detail.kind : mode.kind === 'new' ? mode.type : 'login';
  const type = typeOf(kind);
  const [title, setTitle] = useState(detail?.title ?? '');
  const [titleError, setTitleError] = useState(false);
  const [vault, setVault] = useState(detail ? detail.vault : mode.kind === 'new' ? mode.vault : '');
  const [values, setValues] = useState<Record<string, Value>>(() => {
    const initial: Record<string, Value> = {};
    for (const [name, fieldKind] of type.fields) {
      const existing = detail?.fields.find(field => field.name === name);
      const value = existing ? (existing.concealed ? null : (existing.value ?? '')) : '';
      initial[name] = existing
        ? { kind: existing.kind, value, opened: value, concealed: existing.concealed, origin: existing }
        : { kind: fieldKind, value, opened: value, concealed: CONCEALED.has(fieldKind) };
    }
    return initial;
  });
  const [custom, setCustom] = useState<Custom[]>(() =>
    (detail?.fields ?? [])
      .filter(field => !isTemplateField(kind, field.name) && CUSTOM_KINDS.some(([id]) => id === field.kind))
      .map(field => ({
        key: ++customSeq,
        name: field.name,
        origin: field,
        kind: field.kind,
        value: field.concealed ? null : (field.value ?? ''),
        opened: field.concealed ? null : (field.value ?? ''),
        concealed: field.concealed
      }))
  );
  const [totpOpen, setTotpOpen] = useState(Boolean(detail?.fields.some(field => field.name === 'totp')));
  const [score, setScore] = useState(0);
  const [failure, setFailure] = useState('');
  const [busy, setBusy] = useState(false);
  const focusedRef = useRef<HTMLElement>(null);
  const titleRef = useRef<HTMLInputElement>(null);
  const addField = useRef<HTMLButtonElement>(null);
  const reorderHelp = useId();
  const generateRef = useRef<HTMLButtonElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const has = (name: string) => Boolean(detail?.fields.some(field => field.name === name));
  const password = values.password?.value ?? '';

  useEffect(() => {
    titleRef.current?.focus();
  }, []);

  useLayoutEffect(() => {
    if (!busy && document.activeElement?.contains(titleRef.current)) focusedRef.current?.focus({ preventScroll: true });
  }, [busy]);

  const scored = JSON.stringify({
    title,
    fields: SCORED_FIELDS.filter(name => values[name]?.value).map(name => ({
      name,
      value: values[name].value as string
    }))
  });

  useEffect(() => {
    let alive = true;
    if (kind !== 'login' || !password) {
      setScore(0);
      return;
    }
    api
      .strength(password, JSON.parse(scored))
      .then(result => alive && setScore(result.score))
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [kind, password, scored]);

  const set = (name: string, value: string) => {
    setValues(current => ({ ...current, [name]: { ...current[name], value } }));
    onDirty(true);
  };

  const reveal = (name: string) => async () => {
    const { origin } = values[name];
    if (!detail || !origin) return true;
    try {
      const value = await api.reveal(detail.handle, fieldKey(detail, origin));
      setValues(current => ({ ...current, [name]: { ...current[name], value, opened: value } }));
      return true;
    } catch {
      return false;
    }
  };

  const revealCustom = (row: Custom) => async () => {
    if (!detail || !row.origin) return true;
    try {
      const value = await api.reveal(detail.handle, fieldKey(detail, row.origin));
      setCustom(current => current.map(entry => (entry.key === row.key ? { ...entry, value, opened: value } : entry)));
      return true;
    } catch {
      return false;
    }
  };

  const save = async (event?: FormEvent) => {
    event?.preventDefault();
    if (busy) return;
    if (!title.trim()) {
      setTitleError(true);
      return titleRef.current?.focus();
    }
    const sent = (entry: Value) => (detail ? editedValue(entry.value, entry.opened) : entry.value);
    const fields: FieldInput[] = Object.entries(values).map(([name, entry]) => ({
      name,
      kind: entry.kind,
      value: sent(entry),
      origin: entry.origin?.id
    }));
    for (const row of custom) {
      if (row.name.trim()) {
        fields.push({
          name: row.name.trim(),
          kind: row.kind,
          value: sent(row),
          origin: row.origin?.id,
          added: !row.origin
        });
      }
    }
    for (const field of detail?.fields ?? []) {
      const shown = isTemplateField(kind, field.name)
        ? values[field.name].origin === field
        : CUSTOM_KINDS.some(([id]) => id === field.kind);
      if (!shown) fields.push({ name: field.name, kind: field.kind, value: null, origin: field.id });
    }
    focusedRef.current = document.activeElement as HTMLElement;
    onSaving(true);
    setBusy(true);
    setFailure('');
    try {
      const handle = await api.saveItem({
        handle: detail?.handle ?? null,
        vault,
        kind,
        title: title.trim(),
        fields,
        opened: detail ? openedFrom(detail) : null
      });
      onDirty(false);
      announce(`${type.label} saved`);
      onSaved(handle);
    } catch (error) {
      setFailure(errorText(error));
    } finally {
      setBusy(false);
      onSaving(false);
    }
  };

  const target = vaults.find(entry => entry.id === vault);
  const field = (name: string, label = fieldLabel(kind, name), hint?: string) => {
    const entry = values[name];
    if (!entry) return null;
    return (
      <Labelled key={name} label={label} hint={hint}>
        {id => (
          <Control
            id={id}
            kind={entry.kind}
            label={label}
            value={entry.value}
            existing={has(name)}
            onReveal={reveal(name)}
            onChange={value => set(name, value)}
          />
        )}
      </Labelled>
    );
  };

  const loginFields = () => {
    const both = has('email') && has('username');
    const who = both ? null : has('email') && !has('username') ? 'email' : 'username';
    return (
      <>
        {who ? field(who, 'Username or email') : [field('email'), field('username')]}
        <div className="stack stack--4">
          <Labelled label="Password">
            {id => (
              <RevealInput
                id={id}
                noun="password"
                inputRef={passwordRef}
                value={password}
                placeholder={has('password') && values.password.value === null ? MASK : undefined}
                onReveal={has('password') && values.password.value === null ? reveal('password') : undefined}
                onChange={event => set('password', event.target.value)}
              >
                <button
                  ref={generateRef}
                  type="button"
                  className="btn btn--ghost"
                  aria-haspopup="dialog"
                  aria-expanded="false"
                  onClick={() =>
                    openPopover(
                      generateRef.current as HTMLElement,
                      close => (
                        <Generator
                          onUse={value => {
                            set('password', value);
                            close();
                            passwordRef.current?.focus();
                          }}
                        />
                      ),
                      { label: 'Password generator', align: 'end' }
                    )
                  }
                >
                  <Icon name="action.generate" />
                  Generate
                </button>
              </RevealInput>
            )}
          </Labelled>
          {score > 0 && (
            <span>
              <Strength score={score} />
            </span>
          )}
        </div>
        <div>
          {totpOpen ? (
            <div className="form__row">
              <Labelled label="One-time code" hint="Paste the setup key the site shows next to its QR code.">
                {id => (
                  <input
                    id={id}
                    className="input input--mono"
                    type="text"
                    autoComplete="off"
                    spellCheck={false}
                    placeholder={has('totp') && values.totp.value === null ? MASK : 'Setup key or otpauth:// link'}
                    value={values.totp.value ?? ''}
                    onChange={event => set('totp', event.target.value)}
                  />
                )}
              </Labelled>
              <button
                type="button"
                className="icon-btn"
                aria-label="Remove one-time code"
                data-tip="top-end"
                style={{ marginBottom: 28 }}
                onClick={() => {
                  set('totp', '');
                  setTotpOpen(false);
                }}
              >
                <Icon name="action.close" />
              </button>
            </div>
          ) : (
            <button type="button" className="btn" onClick={() => setTotpOpen(true)}>
              <Icon name="field.totp" />
              Add one-time code
            </button>
          )}
        </div>
        {field('url')}
      </>
    );
  };

  const shown =
    kind === 'login' ? [] : type.fields.map(([name]) => name).filter(name => kind === 'note' || name !== 'note');

  return (
    <>
      <header className="detail__head">
        <Tile glyph={type.icon} color={type.color} size={40} />
        <div className="detail__titles">
          <h2 className="t-heading">{detail ? `Edit ${detail.title}` : `New ${lowerType(type.label)}`}</h2>
          {detail && (
            <div className="detail__meta">
              <span>{type.label}</span>
            </div>
          )}
        </div>
        <div className="cluster">
          <button
            type="button"
            className="btn"
            aria-haspopup="menu"
            aria-expanded="false"
            aria-label={target ? `Vault: ${target.name}` : 'Save in vault'}
            inert={busy}
            onClick={event =>
              openMenu(
                event.currentTarget,
                vaults.map(entry => ({
                  label: entry.name,
                  tile: <VaultTile vault={entry} />,
                  checked: entry.id === vault,
                  onSelect: () => {
                    setVault(entry.id);
                    onDirty(true);
                  }
                })),
                { label: 'Save in vault', align: 'end' }
              )
            }
          >
            {target && <VaultTile vault={target} />}
            <span className="truncate">{target?.name ?? 'Vault'}</span>
            <Icon name="chevron.down" size={14} />
          </button>
          <button type="button" className="btn" onClick={onCancel} inert={busy}>
            Cancel
          </button>
          <button type="button" className="btn btn--primary" onClick={() => save()} disabled={busy} aria-busy={busy}>
            Save
          </button>
        </div>
      </header>
      <div className="detail__scroll" inert={busy}>
        <div className="detail__col">
          <form className="form" noValidate onSubmit={save}>
            {failure && <FieldError>{failure}</FieldError>}
            <Labelled label="Title" error={titleError ? 'Give this item a title.' : undefined}>
              {id => (
                <input
                  ref={titleRef}
                  id={id}
                  className="input"
                  type="text"
                  autoComplete="off"
                  required
                  aria-required="true"
                  aria-invalid={titleError || undefined}
                  value={title}
                  onChange={event => {
                    setTitle(event.target.value);
                    setTitleError(false);
                    onDirty(true);
                  }}
                />
              )}
            </Labelled>
            {kind === 'login' ? loginFields() : shown.map(name => field(name))}
            <h3 className="section-head">Custom fields</h3>
            <span id={reorderHelp} className="sr-only">
              Use Up and Down arrows to move.
            </span>
            <div className="stack stack--8" hidden={!custom.length}>
              {custom.map((row, index) => {
                const meta = CUSTOM_KINDS.find(([id]) => id === row.kind);
                const move = (direction: number, grip: HTMLButtonElement) => {
                  const next = index + direction;
                  if (next < 0 || next >= custom.length) return;
                  const reordered = [...custom];
                  reordered.splice(index, 1);
                  reordered.splice(next, 0, row);
                  setCustom(reordered);
                  onDirty(true);
                  requestAnimationFrame(() => {
                    grip.focus({ preventScroll: true });
                    grip.scrollIntoView({ block: 'nearest' });
                  });
                  announce(`Field moved to position ${next + 1} of ${custom.length}.`);
                };
                const update = (patch: Partial<Custom>) => {
                  setCustom(current => current.map(entry => (entry.key === row.key ? { ...entry, ...patch } : entry)));
                  onDirty(true);
                };
                return (
                  <div
                    key={row.key}
                    className={custom.length > 1 ? 'custom-field' : 'custom-field custom-field--fixed'}
                  >
                    {custom.length > 1 && (
                      <button
                        type="button"
                        className="icon-btn custom-field__reorder"
                        aria-label={`Reorder field ${index + 1} of ${custom.length}`}
                        aria-describedby={reorderHelp}
                        aria-haspopup="menu"
                        aria-expanded="false"
                        onKeyDown={event => {
                          if (event.key !== 'ArrowUp' && event.key !== 'ArrowDown') return;
                          event.preventDefault();
                          move(event.key === 'ArrowUp' ? -1 : 1, event.currentTarget);
                        }}
                        onClick={event => {
                          const grip = event.currentTarget;
                          openMenu(
                            grip,
                            [
                              {
                                label: 'Move up',
                                icon: 'chevron.up',
                                disabled: index === 0,
                                onSelect: () => move(-1, grip)
                              },
                              {
                                label: 'Move down',
                                icon: 'chevron.down',
                                disabled: index === custom.length - 1,
                                onSelect: () => move(1, grip)
                              }
                            ],
                            { label: 'Reorder field' }
                          );
                        }}
                      >
                        <Icon name="action.drag" />
                      </button>
                    )}
                    <Labelled label="Label">
                      {id => (
                        <input
                          id={id}
                          className="input"
                          type="text"
                          placeholder={meta?.[1]}
                          value={row.name}
                          onChange={event => update({ name: event.target.value })}
                        />
                      )}
                    </Labelled>
                    <Labelled label={meta?.[1] ?? row.kind}>
                      {id => (
                        <Control
                          id={id}
                          kind={row.kind}
                          label={row.name || (meta?.[1] ?? '')}
                          value={row.value}
                          existing={Boolean(row.origin)}
                          onReveal={revealCustom(row)}
                          onChange={value => update({ value })}
                        />
                      )}
                    </Labelled>
                    <button
                      type="button"
                      className="icon-btn"
                      aria-label="Remove field"
                      data-tip="top-end"
                      onClick={() => {
                        setCustom(current => current.filter(entry => entry.key !== row.key));
                        onDirty(true);
                        addField.current?.focus();
                      }}
                    >
                      <Icon name="action.close" />
                    </button>
                  </div>
                );
              })}
            </div>
            <div>
              <button
                ref={addField}
                type="button"
                className="btn"
                aria-haspopup="menu"
                aria-expanded="false"
                onClick={event =>
                  openMenu(
                    event.currentTarget,
                    [
                      { heading: 'Field type' },
                      ...CUSTOM_KINDS.map(([id, label, glyph]) => ({
                        label,
                        icon: glyph,
                        onSelect: () => {
                          setCustom(current => [
                            ...current,
                            {
                              key: ++customSeq,
                              name: '',
                              kind: id,
                              value: '',
                              opened: null,
                              concealed: id === 'hidden'
                            }
                          ]);
                          onDirty(true);
                        }
                      }))
                    ],
                    { label: 'Add field' }
                  )
                }
              >
                <Icon name="action.add" />
                Add field
              </button>
            </div>
            {kind !== 'note' && values.note && field('note')}
          </form>
        </div>
      </div>
    </>
  );
}
