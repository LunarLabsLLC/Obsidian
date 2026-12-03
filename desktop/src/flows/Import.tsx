import { type FormEvent, useEffect, useState } from 'react';
import { api, errorText, type ImportPreview, type VaultView } from '../api';
import { FieldError, RevealInput } from '../kit/controls';
import { announce, openMenu } from '../kit/overlay';
import { Icon, Spinner, Tile } from '../kit/visual';
import { typeOf } from '../vault/model';
import { VaultTile } from '../vault/VaultTile';

type Phase = 'sources' | 'password' | 'preview';

const SOURCES: [string, string, string][] = [
  ['Bitwarden', 'JSON, or password-protected encrypted JSON', 'blue'],
  ['Proton Pass', 'Export file from Proton Pass', 'violet'],
  ['CSV file', 'Any manager that exports comma-separated values', 'green'],
  ['Obsidian export', 'An encrypted file exported from Obsidian', 'teal']
];

const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

export function ImportFlow({ onDone, skip }: { onDone: (imported: number) => void; skip: { label: string } }) {
  const [phase, setPhase] = useState<Phase>('sources');
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [vaults, setVaults] = useState<VaultView[]>([]);
  const [target, setTarget] = useState<VaultView | null>(null);
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    api
      .snapshot()
      .then(snapshot => {
        setVaults(snapshot.vaults);
        setTarget(snapshot.vaults.find(vault => vault.personal) ?? snapshot.vaults[0] ?? null);
      })
      .catch(() => {});
  }, []);

  const pick = async () => {
    setError('');
    try {
      const next = await api.importPick();
      if (!next) return;
      setPreview(next);
      setPassword('');
      setPhase(next.needsPassword ? 'password' : 'preview');
    } catch (failure) {
      setError(errorText(failure));
    }
  };

  const unlockFile = async (event: FormEvent) => {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const next = await api.importPick(password);
      setPassword('');
      if (next) {
        setPreview(next);
        setPhase('preview');
      }
    } catch (failure) {
      setError(errorText(failure));
      setPhase('sources');
    } finally {
      setBusy(false);
    }
  };

  const apply = async () => {
    if (!target) return;
    setBusy(true);
    setError('');
    try {
      const count = await api.importApply(target.id);
      announce(`${plural(count, 'item')} imported`);
      onDone(count);
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };

  if (phase === 'password' && preview) {
    return (
      <form className="flow__col flow__col--wide" onSubmit={unlockFile} noValidate>
        <div className="flow__head">
          <h1 className="t-display">Open the export</h1>
          <p className="ident">{preview.file} · read on this device</p>
        </div>
        <div className="field">
          <label className="field__label" htmlFor="file-password">
            File password
          </label>
          <RevealInput
            id="file-password"
            noun="file password"
            autoFocus
            value={password}
            onChange={event => setPassword(event.target.value)}
          />
          <p className="field__hint">The password you set when you exported the file.</p>
        </div>
        <div className="cluster">
          <button type="button" className="btn" onClick={() => setPhase('sources')}>
            Choose another file
          </button>
          <button type="submit" className="btn btn--primary" disabled={!password || busy} aria-busy={busy}>
            {busy && <Spinner />}
            Continue
          </button>
        </div>
      </form>
    );
  }

  if (phase === 'preview' && preview) {
    return (
      <div className="flow__col flow__col--wide">
        <div className="flow__head">
          <h1 className="t-display">Review the import</h1>
          <p className="ident">{preview.file} · read on this device</p>
        </div>
        {preview.kinds.length > 0 ? (
          <ul className="def-list">
            {preview.kinds.map(kind => {
              const type = typeOf(kind.kind);
              return (
                <li key={kind.kind}>
                  <Icon name={type.icon} />
                  <div className="def-list__line">
                    <strong>{type.label}</strong>
                    <span className="tnum">
                      {kind.withCode > 0 ? `${kind.count}, of which ${kind.withCode} have a one-time code` : kind.count}
                    </span>
                  </div>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className="c-secondary">Nothing new to import in this file.</p>
        )}
        {preview.duplicates > 0 && (
          <div className="banner status--neutral" role="status">
            <Icon name="status.neutral" />
            <span>
              {plural(preview.duplicates, 'entry', 'entries')} already in your vault{' '}
              {preview.duplicates === 1 ? 'is' : 'are'} left out.
            </span>
          </div>
        )}
        {preview.warnings > 0 && (
          <div className="banner status--warning">
            <Icon name="status.warning" />
            <span>
              {plural(preview.warnings, 'entry', 'entries')} could not be imported in full and{' '}
              {preview.warnings === 1 ? 'is' : 'are'} imported without the parts Obsidian cannot use.
            </span>
          </div>
        )}
        {target && (
          <div className="field">
            <span className="field__label" id="into-label">
              Import into
            </span>
            <button
              type="button"
              className="btn btn--start"
              id="into"
              aria-haspopup="menu"
              aria-expanded="false"
              aria-labelledby="into-label into"
              onClick={event =>
                openMenu(
                  event.currentTarget,
                  vaults.map(vault => ({
                    label: vault.name,
                    tile: <VaultTile vault={vault} />,
                    checked: vault.id === target.id,
                    onSelect: () => setTarget(vault)
                  })),
                  { label: 'Import into' }
                )
              }
            >
              <VaultTile vault={target} />
              <span className="grow">{target.name}</span>
              <Icon name="chevron.down" size={14} />
            </button>
          </div>
        )}
        {error && <FieldError>{error}</FieldError>}
        <div className="cluster">
          <button type="button" className="btn" onClick={() => setPhase('sources')}>
            Choose another file
          </button>
          <button
            type="button"
            className="btn btn--primary"
            disabled={!preview.total || busy}
            aria-busy={busy}
            onClick={apply}
          >
            {busy && <Spinner />}
            Import {plural(preview.total, 'item')}
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="flow__col flow__col--wide">
      <div className="flow__head">
        <h1 className="t-display">Bring your items</h1>
        <p>
          Export a file from your current password manager and open it here. The file is read on this device and is not
          uploaded.
        </p>
      </div>
      <div className="source-list">
        {SOURCES.map(([name, hint, color]) => (
          <button key={name} type="button" className="source" onClick={pick}>
            <Tile glyph="action.import" color={color} />
            <span className="source__text">
              <span>{name}</span>
              <span>{hint}</span>
            </span>
            <Icon name="chevron.right" />
          </button>
        ))}
      </div>
      {error && <FieldError>{error}</FieldError>}
      <div className="cluster">
        <button type="button" className="btn btn--ghost" onClick={() => onDone(0)}>
          {skip.label}
        </button>
      </div>
    </div>
  );
}
