import { type FormEvent, useEffect, useState } from 'react';
import { api, errorText, type ImportPreview, type VaultView } from '../api';
import { FieldError, RevealInput } from '../kit/controls';
import { announce, openMenu } from '../kit/overlay';
import { Icon, Spinner, Tile } from '../kit/visual';
import { typeOf } from '../vault/model';
import { VaultTile } from '../vault/VaultTile';

type Phase = 'sources' | 'password' | 'preview';

const BACKUP = 'Obsidian backup';

const SOURCES: [string, string, string][] = [
  ['Bitwarden', 'JSON, or password-protected encrypted JSON', 'blue'],
  ['Proton Pass', 'Export file from Proton Pass', 'violet'],
  ['CSV file', 'Any manager that exports comma-separated values', 'green'],
  ['Obsidian export', 'An encrypted file exported from Obsidian', 'teal'],
  [BACKUP, 'Open with the Recovery Key you saved with it', 'violet']
];

const plural = (count: number, one: string, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

const LISTED = 3;

export function skippedLine(skipped: ImportPreview['skipped']): string | null {
  if (skipped.length === 0) return null;
  const named = skipped
    .slice(0, LISTED)
    .map(entry => `${entry.title ?? 'untitled entry'} (${entry.reason})`)
    .join(', ');
  const rest = skipped.length - LISTED;
  return `${plural(skipped.length, 'entry', 'entries')} ${skipped.length === 1 ? 'is' : 'are'} not imported: ${named}${rest > 0 ? `, and ${rest} more` : ''}.`;
}

export function ignoredColumnsLine(columns: string[]): string | null {
  if (columns.length === 0) return null;
  return `${plural(columns.length, 'column')} in this file ${columns.length === 1 ? 'is' : 'are'} not imported: ${columns.join(', ')}.`;
}

export function Head({ page, title, children }: { page: boolean; title: string; children: React.ReactNode }) {
  if (!page) {
    return (
      <div className="flow__head">
        <h1 className="t-display" tabIndex={-1}>
          {title}
        </h1>
        {children}
      </div>
    );
  }
  return (
    <header className="page__head">
      <span className="page__crumb">Settings › Import</span>
      <h1 className="t-heading" tabIndex={-1}>
        {title}
      </h1>
      {children}
    </header>
  );
}

export function ImportFlow({
  onDone,
  onBackup,
  skip,
  page = false
}: {
  onDone: (imported: number) => void;
  onBackup: () => void;
  skip: { label: string };
  page?: boolean;
}) {
  const column = page ? 'page' : 'flow__col flow__col--wide';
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
      const dropped = preview?.skipped.length ?? 0;
      announce(
        dropped > 0
          ? `${plural(count, 'item')} imported, ${plural(dropped, 'entry', 'entries')} not imported`
          : `${plural(count, 'item')} imported`
      );
      onDone(count);
    } catch (failure) {
      setError(errorText(failure));
    } finally {
      setBusy(false);
    }
  };

  if (phase === 'password' && preview) {
    return (
      <form className={column} onSubmit={unlockFile} noValidate>
        <Head page={page} title="Open the export">
          <p className="ident c-secondary">{preview.file} · read on this device</p>
        </Head>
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
    const dropped = skippedLine(preview.skipped);
    const ignored = ignoredColumnsLine(preview.ignoredColumns);
    return (
      <div className={column}>
        <Head page={page} title="Review the import">
          <p className="ident c-secondary">{preview.file} · read on this device</p>
        </Head>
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
        {dropped && (
          <div className="banner status--warning">
            <Icon name="status.warning" />
            <span>{dropped}</span>
          </div>
        )}
        {ignored && (
          <div className="banner status--neutral" role="status">
            <Icon name="status.neutral" />
            <span>{ignored}</span>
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
    <div className={column}>
      <Head page={page} title={page ? 'Import items' : 'Bring your items'}>
        <p className={page ? 'c-secondary' : undefined}>
          Export a file from your current password manager and open it here. The file is read on this device and is not
          uploaded.
        </p>
      </Head>
      <div className="source-list">
        {SOURCES.map(([name, hint, color]) => (
          <button
            key={name}
            id={name === BACKUP ? 'open-backup' : undefined}
            type="button"
            className="source"
            onClick={name === BACKUP ? onBackup : pick}
          >
            <Tile glyph={name === BACKUP ? 'nav.backup' : 'action.import'} color={color} />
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
        <button type="button" className={page ? 'btn' : 'btn btn--ghost'} onClick={() => onDone(0)}>
          {skip.label}
        </button>
      </div>
    </div>
  );
}
